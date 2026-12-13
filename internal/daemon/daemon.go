package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/thiskevinwang/wanghole/internal/control"
	"github.com/thiskevinwang/wanghole/internal/crypto"
	"github.com/thiskevinwang/wanghole/internal/magicsock"
	"github.com/thiskevinwang/wanghole/internal/tun"
	"github.com/thiskevinwang/wanghole/internal/tunnel"
	"github.com/thiskevinwang/wanghole/internal/types"
)

type Config struct {
	ServerURL        string
	AuthKey          string
	Name             string
	StateDir         string
	SocketPath       string
	InterfaceName    string
	Userspace        bool
	UDPPort          int
	DisableDirectUDP bool
	Logger           *log.Logger
}

type managedTunnel struct {
	info   types.ActiveTunnel
	cancel context.CancelFunc
}

// Node is a running wanghole mesh VPN client instance.
type Node struct {
	cfg       Config
	log       *log.Logger
	id        *crypto.Identity
	ctrl      *control.Client
	magic     *magicsock.Conn
	tunDev    tun.Device
	memTUN    *tun.MemTUN
	ipcServer *http.Server
	ipcLn     net.Listener
	startedAt time.Time

	cancelFn context.CancelFunc
	doneCh   <-chan struct{}

	mu         sync.RWMutex
	netMap     types.NetMap
	vipByPub   map[types.PublicKey]netip.Addr
	tunnels    map[string]*managedTunnel
}

func DefaultStateDir() string {
	if env := os.Getenv("WANGHOLE_STATE_DIR"); env != "" {
		return env
	}
	if os.Geteuid() == 0 {
		return "/var/lib/wanghole"
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".wanghole")
	}
	return ".wanghole"
}

func DefaultSocketPath(stateDir string) string {
	if stateDir == "" {
		stateDir = DefaultStateDir()
	}
	cand := filepath.Join(stateDir, "wanghole.sock")
	// macOS sockaddr_un.sun_path maxes out at 104 bytes; fall back to /tmp when stateDir is deep.
	if len(cand) > 100 {
		sum := sha256.Sum256([]byte(stateDir))
		return filepath.Join("/tmp", "wanghole-"+hex.EncodeToString(sum[:6])+".sock")
	}
	return cand
}

func Start(ctx context.Context, cfg Config) (*Node, error) {
	if cfg.ServerURL == "" {
		return nil, errors.New("server URL is required")
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir()
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = DefaultSocketPath(cfg.StateDir)
	}
	if cfg.Name == "" {
		host, _ := os.Hostname()
		cfg.Name = host
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stderr, "[wanghole] ", log.LstdFlags)
	}

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir %s: %w", cfg.StateDir, err)
	}
	idPath := filepath.Join(cfg.StateDir, "identity.json")
	id, err := crypto.LoadOrCreateIdentity(idPath)
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(ctx)
	n := &Node{
		cfg:       cfg,
		log:       logger,
		id:        id,
		ctrl:      control.NewClient(cfg.ServerURL, id),
		startedAt: time.Now(),
		cancelFn:  cancel,
		doneCh:    runCtx.Done(),
		vipByPub:  make(map[types.PublicKey]netip.Addr),
		tunnels:   make(map[string]*managedTunnel),
	}

	magic, err := magicsock.New(magicsock.Options{
		Identity:         id,
		ServerURL:        cfg.ServerURL,
		UDPPort:          cfg.UDPPort,
		DisableDirectUDP: cfg.DisableDirectUDP,
		OnIPPacket:       n.handleInboundIP,
		OnEndpointsChanged: func(eps []netip.AddrPort) {
			uCtx, uCancel := context.WithTimeout(runCtx, 5*time.Second)
			defer uCancel()
			_ = n.ctrl.UpdateEndpoints(uCtx, eps)
		},
	})
	if err != nil {
		cancel()
		return nil, err
	}
	n.magic = magic

	initEndpoints := magic.CandidateEndpoints()
	regCtx, regCancel := context.WithTimeout(runCtx, 10*time.Second)
	nm, err := n.ctrl.Register(regCtx, cfg.Name, cfg.AuthKey, initEndpoints)
	regCancel()
	if err != nil {
		_ = magic.Close()
		cancel()
		return nil, fmt.Errorf("register with %s: %w", cfg.ServerURL, err)
	}
	n.applyNetMap(nm)

	if cfg.Userspace {
		mt := tun.NewMemTUN("userspace0", nm.Self.VIP, true)
		n.tunDev = mt
		n.memTUN = mt
	} else {
		dev, err := tun.OpenOS(cfg.InterfaceName, tun.DefaultMTU)
		if err != nil {
			_ = magic.Close()
			cancel()
			return nil, fmt.Errorf("%w (tip: run with sudo for OS TUN, or pass --userspace)", err)
		}
		if err := tun.ConfigureOS(dev.Name(), nm.Self.VIP, nm.CIDR, dev.MTU()); err != nil {
			_ = dev.Close()
			_ = magic.Close()
			cancel()
			return nil, err
		}
		n.tunDev = dev
	}

	if err := n.startIPC(); err != nil {
		_ = n.tunDev.Close()
		_ = magic.Close()
		cancel()
		return nil, err
	}

	magic.Start(runCtx)
	go n.tunReadLoop(runCtx)
	go n.watchLoop(runCtx)

	// Discover public reflexive UDP endpoint right away.
	go func() {
		sCtx, sCancel := context.WithTimeout(runCtx, 2*time.Second)
		defer sCancel()
		if _, err := magic.ProbeSTUN(sCtx); err == nil {
			_ = n.ctrl.UpdateEndpoints(runCtx, magic.CandidateEndpoints())
		}
	}()

	logger.Printf("node %q online as %s on %s (key %s)", nm.Self.Name, nm.Self.VIP, n.tunDev.Name(), id.PublicKey.Short())
	return n, nil
}

func (n *Node) Identity() *crypto.Identity { return n.id }
func (n *Node) MemTUN() *tun.MemTUN        { return n.memTUN }
func (n *Node) Done() <-chan struct{}      { return n.doneCh }

func (n *Node) Close() error {
	n.cancelFn()
	n.mu.Lock()
	for id, mt := range n.tunnels {
		mt.cancel()
		delete(n.tunnels, id)
	}
	n.mu.Unlock()

	if n.ipcServer != nil {
		_ = n.ipcServer.Close()
	}
	if n.ipcLn != nil {
		_ = n.ipcLn.Close()
	}
	if n.cfg.SocketPath != "" {
		_ = os.Remove(n.cfg.SocketPath)
	}
	if n.tunDev != nil {
		_ = n.tunDev.Close()
	}
	if n.magic != nil {
		_ = n.magic.Close()
	}
	return nil
}

func (n *Node) Status() types.DaemonStatus {
	n.mu.RLock()
	nm := n.netMap
	tuns := make([]types.ActiveTunnel, 0, len(n.tunnels))
	for _, t := range n.tunnels {
		tuns = append(tuns, t.info)
	}
	n.mu.RUnlock()

	pubUDP := ""
	if ap := n.magic.PublicUDP(); ap.IsValid() {
		pubUDP = ap.String()
	}
	ifName := ""
	if n.tunDev != nil {
		ifName = n.tunDev.Name()
	}
	return types.DaemonStatus{
		Running:     true,
		ServerURL:   n.cfg.ServerURL,
		Interface:   ifName,
		Userspace:   n.cfg.Userspace,
		Self:        nm.Self,
		CIDR:        nm.CIDR,
		RelayOnline: n.magic.RelayOnline(),
		PublicUDP:   pubUDP,
		Peers:       n.magic.PeerStatuses(),
		Tunnels:     tuns,
		NetMapVer:   nm.Version,
		StartedAt:   n.startedAt,
	}
}

func (n *Node) Ping(ctx context.Context, target string) (types.PingResult, error) {
	return n.magic.Ping(ctx, target)
}

func (n *Node) StartTunnel(ctx context.Context, mode types.TunnelMode, localTarget, subdomain string, remotePort int) (types.ActiveTunnel, error) {
	tCtx, tCancel := context.WithCancel(context.Background())
	readyCh := make(chan types.ActiveTunnel, 1)
	errCh := make(chan error, 1)

	var once sync.Once
	go func() {
		err := tunnel.RunClient(tCtx, tunnel.ClientOptions{
			ServerURL:   n.cfg.ServerURL,
			Identity:    n.id,
			Mode:        mode,
			Subdomain:   subdomain,
			RemotePort:  remotePort,
			LocalTarget: localTarget,
			OnReady: func(info types.ActiveTunnel) {
				n.mu.Lock()
				n.tunnels[info.ID] = &managedTunnel{info: info, cancel: tCancel}
				n.mu.Unlock()
				once.Do(func() { readyCh <- info })
			},
		})
		if err != nil {
			once.Do(func() { errCh <- err })
		}
	}()

	select {
	case <-ctx.Done():
		tCancel()
		return types.ActiveTunnel{}, ctx.Err()
	case err := <-errCh:
		tCancel()
		return types.ActiveTunnel{}, err
	case info := <-readyCh:
		return info, nil
	}
}

func (n *Node) StopTunnel(id string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, mt := range n.tunnels {
		if k == id || mt.info.Subdomain == id {
			mt.cancel()
			delete(n.tunnels, k)
			return true
		}
	}
	return false
}

func (n *Node) applyNetMap(nm types.NetMap) {
	vipMap := make(map[types.PublicKey]netip.Addr, len(nm.Peers))
	for _, p := range nm.Peers {
		vipMap[p.PublicKey] = p.VIP
	}
	n.mu.Lock()
	n.netMap = nm
	n.vipByPub = vipMap
	n.mu.Unlock()
	n.magic.ApplyNetMap(nm)
}

func (n *Node) tunReadLoop(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		nr, err := n.tunDev.Read(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) {
				return
			}
			continue
		}
		pkt := buf[:nr]
		_, dst, ok := tun.ParseIPv4Addrs(pkt)
		if !ok {
			continue
		}
		n.mu.RLock()
		cidr := n.netMap.CIDR
		selfVIP := n.netMap.Self.VIP
		n.mu.RUnlock()

		if dst == selfVIP || !cidr.Contains(dst) {
			continue
		}
		_ = n.magic.SendIP(dst, pkt)
	}
}

func (n *Node) handleInboundIP(srcPeer types.PublicKey, pkt []byte) {
	srcIP, dstIP, ok := tun.ParseIPv4Addrs(pkt)
	if !ok {
		return
	}
	n.mu.RLock()
	expectedSrc, known := n.vipByPub[srcPeer]
	selfVIP := n.netMap.Self.VIP
	n.mu.RUnlock()

	// Strict cryptokey routing check: prevent any peer from spoofing another node's mesh IP.
	if !known || srcIP != expectedSrc || dstIP != selfVIP {
		return
	}
	_, _ = n.tunDev.Write(pkt)
}

func (n *Node) watchLoop(ctx context.Context) {
	backoff := 300 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		n.mu.RLock()
		ver := n.netMap.Version
		n.mu.RUnlock()

		nm, err := n.ctrl.WatchNetMap(ctx, ver)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 300 * time.Millisecond
		if nm.Version > ver {
			n.applyNetMap(nm)
		}
	}
}

func (n *Node) startIPC() error {
	if n.cfg.SocketPath == "" {
		return nil
	}
	// Check if another live daemon already owns the socket before unlinking.
	if existing, err := net.DialTimeout("unix", n.cfg.SocketPath, 300*time.Millisecond); err == nil {
		_ = existing.Close()
		return fmt.Errorf("wanghole daemon is already running on %s", n.cfg.SocketPath)
	}
	_ = os.Remove(n.cfg.SocketPath)

	ln, err := net.Listen("unix", n.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("listen ipc socket %s: %w", n.cfg.SocketPath, err)
	}
	_ = os.Chmod(n.cfg.SocketPath, 0o600)
	n.ipcLn = ln

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, n.Status())
	})
	mux.HandleFunc("POST /v1/ping", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Target string `json:"target"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Target == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target required"})
			return
		}
		pCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		res, err := n.Ping(pCtx, req.Target)
		if err != nil {
			writeJSON(w, http.StatusGatewayTimeout, types.PingResult{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /v1/tunnels", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Mode        types.TunnelMode `json:"mode"`
			LocalTarget string           `json:"local_target"`
			Subdomain   string           `json:"subdomain"`
			RemotePort  int              `json:"remote_port"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		tCtx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		info, err := n.StartTunnel(tCtx, req.Mode, req.LocalTarget, req.Subdomain, req.RemotePort)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, info)
	})
	mux.HandleFunc("DELETE /v1/tunnels/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/tunnels/")
		if !n.StopTunnel(id) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"stopped": id})
	})
	mux.HandleFunc("POST /v1/shutdown", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"stopping": true})
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = n.Close()
		}()
	})

	srv := &http.Server{Handler: mux}
	n.ipcServer = srv
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// IPCClient talks to a running local wanghole daemon over its Unix domain socket.
type IPCClient struct {
	socketPath string
	http       *http.Client
}

func NewIPCClient(socketPath string) *IPCClient {
	if socketPath == "" {
		socketPath = DefaultSocketPath("")
	}
	return &IPCClient{
		socketPath: socketPath,
		http: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", socketPath)
				},
			},
		},
	}
}

func (c *IPCClient) Status(ctx context.Context) (types.DaemonStatus, error) {
	var st types.DaemonStatus
	err := c.do(ctx, http.MethodGet, "/v1/status", nil, &st)
	return st, err
}

func (c *IPCClient) Ping(ctx context.Context, target string) (types.PingResult, error) {
	var res types.PingResult
	err := c.do(ctx, http.MethodPost, "/v1/ping", map[string]string{"target": target}, &res)
	if err != nil {
		return res, err
	}
	if res.Error != "" {
		return res, errors.New(res.Error)
	}
	return res, nil
}

func (c *IPCClient) StartTunnel(ctx context.Context, mode types.TunnelMode, localTarget, subdomain string, remotePort int) (types.ActiveTunnel, error) {
	var info types.ActiveTunnel
	err := c.do(ctx, http.MethodPost, "/v1/tunnels", map[string]any{
		"mode":         mode,
		"local_target": localTarget,
		"subdomain":    subdomain,
		"remote_port":  remotePort,
	}, &info)
	return info, err
}

func (c *IPCClient) StopTunnel(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/tunnels/"+id, nil, nil)
}

func (c *IPCClient) Shutdown(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/shutdown", nil, nil)
}

func (c *IPCClient) do(ctx context.Context, method, path string, body any, dst any) error {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach wanghole daemon at %s (is `wanghole up` running?): %w", c.socketPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("daemon returned %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil {
		return json.NewDecoder(resp.Body).Decode(dst)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
