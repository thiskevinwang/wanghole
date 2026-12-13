package magicsock

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thiskevinwang/wanghole/internal/crypto"
	"github.com/thiskevinwang/wanghole/internal/relay"
	"github.com/thiskevinwang/wanghole/internal/types"
	"github.com/thiskevinwang/wanghole/internal/wire"
)

const (
	directPathTTL      = 35 * time.Second
	discoProbeCooldown = 1500 * time.Millisecond
	maxQueuedPackets   = 32
)

type Options struct {
	Identity           *crypto.Identity
	ServerURL          string
	UDPPort            int
	DisableDirectUDP   bool
	OnIPPacket         func(src types.PublicKey, pkt []byte)
	OnEndpointsChanged func(eps []netip.AddrPort)
}

type peerState struct {
	mu             sync.Mutex
	info           types.Peer
	extraEndpoints []netip.AddrPort
	directAddr     netip.AddrPort
	lastDirectRx   time.Time
	lastRx         time.Time
	lastHandshake  time.Time
	lastHandshakeTx time.Time
	lastDiscoProbe time.Time
	queue          [][]byte

	txBytes atomic.Uint64
	rxBytes atomic.Uint64
	rttNano atomic.Int64
}

func (ps *peerState) activeDirect(now time.Time, disabled bool) (netip.AddrPort, bool) {
	if disabled {
		return netip.AddrPort{}, false
	}
	if ps.directAddr.IsValid() && now.Sub(ps.lastDirectRx) < directPathTTL {
		return ps.directAddr, true
	}
	return netip.AddrPort{}, false
}

type pendingDisco struct {
	peer     types.PublicKey
	addr     netip.AddrPort
	sentNano int64
}

type pingKey struct {
	peer types.PublicKey
	seq  uint32
}

// Conn manages encrypted peer sessions over direct UDP (with STUN + disco hole-punching)
// and seamless fallback over the control server's encrypted relay.
type Conn struct {
	opts   Options
	engine *crypto.Engine
	relay  *relay.Client
	udp    *net.UDPConn

	mu          sync.RWMutex
	peersByPub  map[types.PublicKey]*peerState
	peersByVIP  map[netip.Addr]*peerState
	peersByName map[string]*peerState
	stunPort    int
	publicUDP   netip.AddrPort
	lastEPs     []netip.AddrPort

	discoMu  sync.Mutex
	discoTxs map[wire.TxID]pendingDisco
	stunTxs  map[wire.TxID]chan netip.AddrPort

	pingMu      sync.Mutex
	pingSeq     atomic.Uint32
	pingWaiters map[pingKey]chan types.PingResult

	closed atomic.Bool
}

func New(opts Options) (*Conn, error) {
	if opts.Identity == nil {
		return nil, errors.New("identity is required")
	}
	var udpConn *net.UDPConn
	if !opts.DisableDirectUDP {
		var err error
		udpConn, err = net.ListenUDP("udp4", &net.UDPAddr{Port: opts.UDPPort})
		if err != nil {
			return nil, fmt.Errorf("bind udp4 socket: %w", err)
		}
	}

	c := &Conn{
		opts:        opts,
		udp:         udpConn,
		peersByPub:  make(map[types.PublicKey]*peerState),
		peersByVIP:  make(map[netip.Addr]*peerState),
		peersByName: make(map[string]*peerState),
		discoTxs:    make(map[wire.TxID]pendingDisco),
		stunTxs:     make(map[wire.TxID]chan netip.AddrPort),
		pingWaiters: make(map[pingKey]chan types.PingResult),
	}
	c.engine = crypto.NewEngine(opts.Identity, c.isAuthorizedPeer)
	c.relay = relay.NewClient(opts.ServerURL, opts.Identity, c.handleRelayPacket)
	return c, nil
}

func (c *Conn) Start(ctx context.Context) {
	go c.relay.Run(ctx)
	if c.udp != nil {
		go c.readUDPLoop(ctx)
	}
	go c.maintenanceLoop(ctx)
}

func (c *Conn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	if c.udp != nil {
		return c.udp.Close()
	}
	return nil
}

func (c *Conn) RelayOnline() bool {
	return c.relay.Online()
}

func (c *Conn) PublicUDP() netip.AddrPort {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.publicUDP
}

func (c *Conn) CandidateEndpoints() []netip.AddrPort {
	if c.udp == nil {
		return nil
	}
	port := uint16(c.udp.LocalAddr().(*net.UDPAddr).Port)
	var out []netip.AddrPort

	c.mu.RLock()
	pubUDP := c.publicUDP
	c.mu.RUnlock()
	if pubUDP.IsValid() {
		out = append(out, pubUDP)
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(ip4)
				if !ok {
					continue
				}
				// Skip wanghole CGNAT TUN addresses so we never advertise tunnel VIPs as underlay endpoints.
				if netip.MustParsePrefix("100.64.0.0/10").Contains(addr) {
					continue
				}
				ep := netip.AddrPortFrom(addr, port)
				if !slices.Contains(out, ep) {
					out = append(out, ep)
				}
			}
		}
	}
	loop := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	if !slices.Contains(out, loop) {
		out = append(out, loop)
	}
	return out
}

// ApplyNetMap updates known peers, STUN port, and triggers endpoint refresh if needed.
func (c *Conn) ApplyNetMap(nm types.NetMap) {
	c.mu.Lock()
	if nm.STUNUDPPort > 0 {
		c.stunPort = nm.STUNUDPPort
	}
	seen := make(map[types.PublicKey]bool, len(nm.Peers))
	c.peersByVIP = make(map[netip.Addr]*peerState, len(nm.Peers))
	c.peersByName = make(map[string]*peerState, len(nm.Peers))

	for _, p := range nm.Peers {
		seen[p.PublicKey] = true
		ps, ok := c.peersByPub[p.PublicKey]
		if !ok {
			ps = &peerState{}
			c.peersByPub[p.PublicKey] = ps
		}
		ps.mu.Lock()
		ps.info = p
		ps.mu.Unlock()
		if p.VIP.IsValid() {
			c.peersByVIP[p.VIP] = ps
		}
		if p.Name != "" {
			c.peersByName[p.Name] = ps
		}
	}
	for pub := range c.peersByPub {
		if !seen[pub] {
			delete(c.peersByPub, pub)
		}
	}
	c.mu.Unlock()
}

// ProbeSTUN sends a STUN request to wanghole-server's UDP port and updates the observed public AddrPort.
func (c *Conn) ProbeSTUN(ctx context.Context) (netip.AddrPort, error) {
	if c.udp == nil {
		return netip.AddrPort{}, errors.New("direct UDP disabled")
	}
	c.mu.RLock()
	port := c.stunPort
	c.mu.RUnlock()

	u, err := url.Parse(c.opts.ServerURL)
	if err != nil {
		return netip.AddrPort{}, err
	}
	host := u.Hostname()
	if port == 0 {
		if pStr := u.Port(); pStr != "" {
			port, _ = strconv.Atoi(pStr)
		}
	}
	if host == "" || port == 0 {
		return netip.AddrPort{}, errors.New("stun host/port unknown")
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve stun host %s: %w", host, err)
	}

	var tx wire.TxID
	_, _ = rand.Read(tx[:])
	ch := make(chan netip.AddrPort, 1)

	c.discoMu.Lock()
	c.stunTxs[tx] = ch
	c.discoMu.Unlock()
	defer func() {
		c.discoMu.Lock()
		delete(c.stunTxs, tx)
		c.discoMu.Unlock()
	}()

	target := &net.UDPAddr{IP: ips[0], Port: port}
	if _, err := c.udp.WriteToUDP(wire.EncodeSTUNReq(tx), target); err != nil {
		return netip.AddrPort{}, err
	}

	select {
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	case <-time.After(1500 * time.Millisecond):
		return netip.AddrPort{}, errors.New("stun timeout")
	case ap := <-ch:
		c.mu.Lock()
		c.publicUDP = ap
		c.mu.Unlock()
		c.checkEndpointChange()
		return ap, nil
	}
}

// SendIP encrypts and routes a raw IPv4 packet to the mesh peer owning dstVIP.
func (c *Conn) SendIP(dstVIP netip.Addr, ipPkt []byte) error {
	c.mu.RLock()
	ps := c.peersByVIP[dstVIP]
	c.mu.RUnlock()
	if ps == nil {
		return fmt.Errorf("no peer for VIP %s", dstVIP)
	}
	return c.sendInner(ps, wire.WrapInner(wire.InnerIPPacket, ipPkt))
}

// Ping sends an end-to-end encrypted mesh echo probe to a peer (by name or VIP) and measures RTT and path.
func (c *Conn) Ping(ctx context.Context, target string) (types.PingResult, error) {
	ps := c.lookupPeer(target)
	if ps == nil {
		return types.PingResult{}, fmt.Errorf("unknown peer %q", target)
	}
	ps.mu.Lock()
	peerInfo := ps.info
	ps.mu.Unlock()

	// Kick off disco hole-punching in parallel so direct UDP comes up immediately if reachable.
	c.probePeer(ps, true, true)

	seq := c.pingSeq.Add(1)
	key := pingKey{peer: peerInfo.PublicKey, seq: seq}
	waitCh := make(chan types.PingResult, 1)

	c.pingMu.Lock()
	c.pingWaiters[key] = waitCh
	c.pingMu.Unlock()
	defer func() {
		c.pingMu.Lock()
		delete(c.pingWaiters, key)
		c.pingMu.Unlock()
	}()

	payload := wire.EncodeEcho(wire.InnerEchoReq, seq, time.Now().UnixNano())
	if err := c.sendInner(ps, payload); err != nil {
		return types.PingResult{}, err
	}

	select {
	case <-ctx.Done():
		return types.PingResult{}, ctx.Err()
	case res := <-waitCh:
		res.PeerName = peerInfo.Name
		res.PeerVIP = peerInfo.VIP.String()
		return res, nil
	}
}

func (c *Conn) PeerStatuses() []types.PeerStatus {
	now := time.Now()
	c.mu.RLock()
	list := make([]*peerState, 0, len(c.peersByPub))
	for _, ps := range c.peersByPub {
		list = append(list, ps)
	}
	c.mu.RUnlock()

	out := make([]types.PeerStatus, 0, len(list))
	for _, ps := range list {
		ps.mu.Lock()
		info := ps.info
		dAddr, hasDirect := ps.activeDirect(now, c.opts.DisableDirectUDP)
		lastHS := ps.lastHandshake
		lastRx := ps.lastRx
		ps.mu.Unlock()

		sess := c.engine.ActiveSession(info.PublicKey)
		path := "idle"
		directStr := ""
		if hasDirect {
			path = "direct"
			directStr = dAddr.String()
		} else if sess != nil || (info.Online && c.relay.Online()) {
			path = "relay"
		}
		var rttMS float64
		if ns := ps.rttNano.Load(); ns > 0 {
			rttMS = float64(ns) / 1e6
		}

		out = append(out, types.PeerStatus{
			PublicKey:     info.PublicKey,
			Name:          info.Name,
			VIP:           info.VIP,
			Online:        info.Online,
			Path:          path,
			DirectAddr:    directStr,
			Endpoints:     slices.Clone(info.Endpoints),
			HasSession:    sess != nil,
			LastHandshake: lastHS,
			LastRx:        lastRx,
			TxBytes:       ps.txBytes.Load(),
			RxBytes:       ps.rxBytes.Load(),
			RTTMillis:     rttMS,
		})
	}
	slices.SortFunc(out, func(a, b types.PeerStatus) int {
		return a.VIP.Compare(b.VIP)
	})
	return out
}

func (c *Conn) lookupPeer(target string) *peerState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if ps, ok := c.peersByName[target]; ok {
		return ps
	}
	if ip, err := netip.ParseAddr(target); err == nil {
		if ps, ok := c.peersByVIP[ip]; ok {
			return ps
		}
	}
	return nil
}

func (c *Conn) isAuthorizedPeer(pub types.PublicKey) bool {
	c.mu.RLock()
	_, ok := c.peersByPub[pub]
	c.mu.RUnlock()
	return ok
}

func (c *Conn) sendInner(ps *peerState, inner []byte) error {
	now := time.Now()
	ps.mu.Lock()
	peerPub := ps.info.PublicKey
	directAddr, hasDirect := ps.activeDirect(now, c.opts.DisableDirectUDP)
	ps.mu.Unlock()

	if !hasDirect {
		c.probePeer(ps, false, true)
	}

	sess := c.engine.ActiveSession(peerPub)
	if sess != nil {
		if sess.NeedsRekey(now) {
			c.initiateHandshake(ps)
		}
		rIdx, counter, ct := sess.Seal(inner)
		wirePkt := wire.EncodeData(rIdx, counter, ct)
		ps.txBytes.Add(uint64(len(inner)))
		return c.transmitWire(peerPub, directAddr, hasDirect, wirePkt)
	}

	// Queue packet while handshake completes so initial packets are not lost.
	ps.mu.Lock()
	if len(ps.queue) >= maxQueuedPackets {
		ps.queue = ps.queue[1:]
	}
	cp := make([]byte, len(inner))
	copy(cp, inner)
	ps.queue = append(ps.queue, cp)
	ps.mu.Unlock()

	c.initiateHandshake(ps)
	return nil
}

func (c *Conn) initiateHandshake(ps *peerState) {
	now := time.Now()
	ps.mu.Lock()
	if now.Sub(ps.lastHandshakeTx) < 500*time.Millisecond {
		ps.mu.Unlock()
		return
	}
	ps.lastHandshakeTx = now
	peerPub := ps.info.PublicKey
	directAddr, hasDirect := ps.activeDirect(now, c.opts.DisableDirectUDP)
	ps.mu.Unlock()

	initBody, err := c.engine.CreateHandshakeInit(peerPub)
	if err != nil {
		return
	}
	pkt := wire.EncodeHandshakeInit(initBody)
	_ = c.transmitWire(peerPub, directAddr, hasDirect, pkt)
}

func (c *Conn) flushPeerQueue(ps *peerState, sess *crypto.Session) {
	now := time.Now()
	ps.mu.Lock()
	if len(ps.queue) == 0 {
		ps.mu.Unlock()
		return
	}
	queued := ps.queue
	ps.queue = nil
	peerPub := ps.info.PublicKey
	directAddr, hasDirect := ps.activeDirect(now, c.opts.DisableDirectUDP)
	ps.mu.Unlock()

	for _, inner := range queued {
		rIdx, counter, ct := sess.Seal(inner)
		wirePkt := wire.EncodeData(rIdx, counter, ct)
		ps.txBytes.Add(uint64(len(inner)))
		_ = c.transmitWire(peerPub, directAddr, hasDirect, wirePkt)
	}
}

func (c *Conn) transmitWire(peerPub types.PublicKey, directAddr netip.AddrPort, hasDirect bool, pkt []byte) error {
	if hasDirect && c.udp != nil {
		_, err := c.udp.WriteToUDPAddrPort(pkt, directAddr)
		if err == nil {
			return nil
		}
	}
	return c.relay.Send(peerPub, pkt)
}

func (c *Conn) probePeer(ps *peerState, force bool, sendCallMeMaybe bool) {
	if c.opts.DisableDirectUDP || c.udp == nil {
		return
	}
	now := time.Now()
	ps.mu.Lock()
	if !force && now.Sub(ps.lastDiscoProbe) < discoProbeCooldown {
		ps.mu.Unlock()
		return
	}
	ps.lastDiscoProbe = now
	peerPub := ps.info.PublicKey
	eps := make([]netip.AddrPort, 0, len(ps.info.Endpoints)+len(ps.extraEndpoints)+1)
	for _, ep := range ps.info.Endpoints {
		if !slices.Contains(eps, ep) {
			eps = append(eps, ep)
		}
	}
	for _, ep := range ps.extraEndpoints {
		if !slices.Contains(eps, ep) {
			eps = append(eps, ep)
		}
	}
	if ps.directAddr.IsValid() && !slices.Contains(eps, ps.directAddr) {
		eps = append(eps, ps.directAddr)
	}
	ps.mu.Unlock()

	for _, ep := range eps {
		var tx wire.TxID
		_, _ = rand.Read(tx[:])
		sentNano := time.Now().UnixNano()

		c.discoMu.Lock()
		c.discoTxs[tx] = pendingDisco{peer: peerPub, addr: ep, sentNano: sentNano}
		c.discoMu.Unlock()

		pingPkt := wire.EncodeDiscoPing(wire.DiscoPing{
			TxID:      tx,
			Sender:    c.opts.Identity.PublicKey,
			Target:    peerPub,
			Timestamp: sentNano,
		}, c.opts.Identity.Sign)
		_, _ = c.udp.WriteToUDPAddrPort(pingPkt, ep)
	}

	if sendCallMeMaybe && c.relay.Online() {
		myEPs := c.CandidateEndpoints()
		if len(myEPs) > 0 {
			if cmmPkt, err := wire.EncodeCallMeMaybe(wire.CallMeMaybe{
				Sender:    c.opts.Identity.PublicKey,
				Timestamp: now.UnixNano(),
				Endpoints: myEPs,
			}, c.opts.Identity.Sign); err == nil {
				_ = c.relay.Send(peerPub, cmmPkt)
			}
		}
	}
}

func (c *Conn) verifyPeerSig(sender types.PublicKey, msg, sig []byte) bool {
	c.mu.RLock()
	ps := c.peersByPub[sender]
	c.mu.RUnlock()
	if ps == nil {
		return false
	}
	ps.mu.Lock()
	signPub := ps.info.SigningKey
	ps.mu.Unlock()
	return crypto.VerifySignature(signPub, msg, sig)
}

func (c *Conn) readUDPLoop(ctx context.Context) {
	var buf [65535]byte
	for {
		n, srcAddr, err := c.udp.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			if ctx.Err() != nil || c.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		srcAddr = unmapAddrPort(srcAddr)
		pkt := buf[:n]

		switch pkt[0] {
		case wire.TypeSTUNResp:
			tx, observed, err := wire.DecodeSTUNResp(pkt)
			if err != nil {
				continue
			}
			c.discoMu.Lock()
			ch, ok := c.stunTxs[tx]
			c.discoMu.Unlock()
			if ok {
				select {
				case ch <- unmapAddrPort(observed):
				default:
				}
			}

		case wire.TypeDiscoPing:
			dp, err := wire.DecodeDiscoPing(pkt, c.verifyPeerSig)
			if err != nil || dp.Target != c.opts.Identity.PublicKey {
				continue
			}
			c.noteDirectRx(dp.Sender, srcAddr)
			pongPkt, err := wire.EncodeDiscoPong(wire.DiscoPong{
				TxID:     dp.TxID,
				Sender:   c.opts.Identity.PublicKey,
				Target:   dp.Sender,
				Observed: srcAddr,
			}, c.opts.Identity.Sign)
			if err == nil {
				_, _ = c.udp.WriteToUDPAddrPort(pongPkt, srcAddr)
			}

		case wire.TypeDiscoPong:
			dp, err := wire.DecodeDiscoPong(pkt, c.verifyPeerSig)
			if err != nil || dp.Target != c.opts.Identity.PublicKey {
				continue
			}
			nowNano := time.Now().UnixNano()
			c.discoMu.Lock()
			pend, ok := c.discoTxs[dp.TxID]
			if ok {
				delete(c.discoTxs, dp.TxID)
			}
			c.discoMu.Unlock()

			ps := c.noteDirectRx(dp.Sender, srcAddr)
			if ok && pend.peer == dp.Sender && ps != nil && nowNano > pend.sentNano {
				ps.rttNano.Store(nowNano - pend.sentNano)
			}

		case wire.TypeHandshakeInit:
			peerPub, respBody, err := c.engine.HandleHandshakeInit(pkt[1:])
			if err != nil {
				continue
			}
			ps := c.noteDirectHandshake(peerPub, srcAddr, true)
			_, _ = c.udp.WriteToUDPAddrPort(wire.EncodeHandshakeResp(respBody), srcAddr)
			if ps != nil {
				if sess := c.engine.ActiveSession(peerPub); sess != nil {
					c.flushPeerQueue(ps, sess)
				}
			}

		case wire.TypeHandshakeResp:
			sess, err := c.engine.HandleHandshakeResp(pkt[1:])
			if err != nil {
				continue
			}
			ps := c.noteDirectHandshake(sess.Peer, srcAddr, true)
			if ps != nil {
				c.flushPeerQueue(ps, sess)
			}

		case wire.TypeData:
			c.handleDataPacket(pkt, srcAddr, true, types.PublicKey{})
		}
	}
}

func (c *Conn) handleRelayPacket(srcPub types.PublicKey, pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	switch pkt[0] {
	case wire.TypeCallMeMaybe:
		cmm, err := wire.DecodeCallMeMaybe(pkt, c.verifyPeerSig)
		if err != nil || cmm.Sender != srcPub {
			return
		}
		c.mu.RLock()
		ps := c.peersByPub[srcPub]
		c.mu.RUnlock()
		if ps == nil {
			return
		}
		ps.mu.Lock()
		ps.extraEndpoints = cmm.Endpoints
		ps.mu.Unlock()
		// Respond with UDP DiscoPings immediately to open symmetric NAT pinholes!
		c.probePeer(ps, true, false)

	case wire.TypeHandshakeInit:
		peerPub, respBody, err := c.engine.HandleHandshakeInit(pkt[1:])
		if err != nil || peerPub != srcPub {
			return
		}
		ps := c.noteDirectHandshake(peerPub, netip.AddrPort{}, false)
		_ = c.relay.Send(peerPub, wire.EncodeHandshakeResp(respBody))
		if ps != nil {
			if sess := c.engine.ActiveSession(peerPub); sess != nil {
				c.flushPeerQueue(ps, sess)
			}
			c.probePeer(ps, false, false)
		}

	case wire.TypeHandshakeResp:
		sess, err := c.engine.HandleHandshakeResp(pkt[1:])
		if err != nil || sess.Peer != srcPub {
			return
		}
		ps := c.noteDirectHandshake(sess.Peer, netip.AddrPort{}, false)
		if ps != nil {
			c.flushPeerQueue(ps, sess)
		}

	case wire.TypeData:
		c.handleDataPacket(pkt, netip.AddrPort{}, false, srcPub)
	}
}

func (c *Conn) handleDataPacket(pkt []byte, srcAddr netip.AddrPort, isDirect bool, relaySender types.PublicKey) {
	rIdx, counter, ct, err := wire.DecodeData(pkt)
	if err != nil {
		return
	}
	sess := c.engine.SessionByIndex(rIdx)
	if sess == nil {
		return
	}
	if !isDirect && sess.Peer != relaySender {
		return
	}
	inner, err := sess.Open(rIdx, counter, ct)
	if err != nil {
		return
	}

	c.mu.RLock()
	ps := c.peersByPub[sess.Peer]
	c.mu.RUnlock()
	if ps == nil {
		return
	}

	now := time.Now()
	ps.mu.Lock()
	ps.lastRx = now
	if isDirect && srcAddr.IsValid() {
		ps.directAddr = srcAddr
		ps.lastDirectRx = now
	}
	directForReply, hasDirect := ps.activeDirect(now, c.opts.DisableDirectUDP)
	ps.mu.Unlock()
	ps.rxBytes.Add(uint64(len(inner)))

	kind, payload, err := wire.UnwrapInner(inner)
	if err != nil {
		return
	}
	switch kind {
	case wire.InnerIPPacket:
		if c.opts.OnIPPacket != nil {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			c.opts.OnIPPacket(sess.Peer, cp)
		}

	case wire.InnerEchoReq:
		seq, sentNano, err := wire.DecodeEcho(payload)
		if err != nil {
			return
		}
		replyInner := wire.EncodeEcho(wire.InnerEchoResp, seq, sentNano)
		if curSess := c.engine.ActiveSession(sess.Peer); curSess != nil {
			ri, cnt, rct := curSess.Seal(replyInner)
			_ = c.transmitWire(sess.Peer, directForReply, hasDirect, wire.EncodeData(ri, cnt, rct))
		}

	case wire.InnerEchoResp:
		seq, sentNano, err := wire.DecodeEcho(payload)
		if err != nil {
			return
		}
		rttMS := float64(time.Now().UnixNano()-sentNano) / 1e6
		ps.rttNano.Store(time.Now().UnixNano() - sentNano)

		path := "relay"
		epStr := ""
		if isDirect && srcAddr.IsValid() {
			path = "direct"
			epStr = srcAddr.String()
		}
		c.pingMu.Lock()
		ch, ok := c.pingWaiters[pingKey{peer: sess.Peer, seq: seq}]
		c.pingMu.Unlock()
		if ok {
			select {
			case ch <- types.PingResult{
				Seq:       int(seq),
				RTTMillis: rttMS,
				Path:      path,
				Endpoint:  epStr,
			}:
			default:
			}
		}
	}
}

func (c *Conn) noteDirectRx(peer types.PublicKey, addr netip.AddrPort) *peerState {
	c.mu.RLock()
	ps := c.peersByPub[peer]
	c.mu.RUnlock()
	if ps == nil {
		return nil
	}
	now := time.Now()
	ps.mu.Lock()
	ps.directAddr = addr
	ps.lastDirectRx = now
	ps.lastRx = now
	ps.mu.Unlock()
	return ps
}

func (c *Conn) noteDirectHandshake(peer types.PublicKey, addr netip.AddrPort, isDirect bool) *peerState {
	c.mu.RLock()
	ps := c.peersByPub[peer]
	c.mu.RUnlock()
	if ps == nil {
		return nil
	}
	now := time.Now()
	ps.mu.Lock()
	ps.lastHandshake = now
	ps.lastRx = now
	if isDirect && addr.IsValid() {
		ps.directAddr = addr
		ps.lastDirectRx = now
	}
	ps.mu.Unlock()
	return ps
}

func (c *Conn) checkEndpointChange() {
	eps := c.CandidateEndpoints()
	c.mu.Lock()
	changed := !slices.Equal(c.lastEPs, eps)
	if changed {
		c.lastEPs = slices.Clone(eps)
	}
	c.mu.Unlock()
	if changed && c.opts.OnEndpointsChanged != nil {
		c.opts.OnEndpointsChanged(eps)
	}
}

func (c *Conn) maintenanceLoop(ctx context.Context) {
	if c.udp != nil {
		c.checkEndpointChange()
		_, _ = c.ProbeSTUN(ctx)
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if c.udp != nil {
				_, _ = c.ProbeSTUN(ctx)
				c.checkEndpointChange()
			}
			// Garbage-collect stale disco tx entries and refresh active peer direct paths.
			nowNano := time.Now().UnixNano()
			c.discoMu.Lock()
			for tx, pd := range c.discoTxs {
				if nowNano-pd.sentNano > int64(15*time.Second) {
					delete(c.discoTxs, tx)
				}
			}
			c.discoMu.Unlock()

			c.mu.RLock()
			peers := make([]*peerState, 0, len(c.peersByPub))
			for _, ps := range c.peersByPub {
				peers = append(peers, ps)
			}
			c.mu.RUnlock()

			for _, ps := range peers {
				ps.mu.Lock()
				pub := ps.info.PublicKey
				online := ps.info.Online
				ps.mu.Unlock()
				if online && c.engine.ActiveSession(pub) != nil {
					c.probePeer(ps, false, false)
				}
			}
		}
	}
}

func unmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	if ap.Addr().Is4In6() {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap
}
