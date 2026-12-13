package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thiskevinwang/wanghole/internal/crypto"
	"github.com/thiskevinwang/wanghole/internal/types"
)

const (
	UpgradeProto = "wanghole-relay/1"

	frameSendPacket byte = 0x01
	frameRecvPacket byte = 0x02
	framePing       byte = 0x03
	framePong       byte = 0x04

	maxFramePayload = 65535
)

type AuthorizeNodeFunc func(pub types.PublicKey, signPub types.SigningPublicKey) error
type PresenceFunc func(pub types.PublicKey, online bool)

type Server struct {
	authorize  AuthorizeNodeFunc
	onPresence PresenceFunc

	mu      sync.RWMutex
	clients map[types.PublicKey]*serverClient
	nextGen atomic.Uint64
}

type serverClient struct {
	pub    types.PublicKey
	gen    uint64
	conn   net.Conn
	sendCh chan []byte
	done   chan struct{}
	once   sync.Once
}

func (c *serverClient) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

func NewServer(authorize AuthorizeNodeFunc, onPresence PresenceFunc) *Server {
	return &Server{
		authorize:  authorize,
		onPresence: onPresence,
		clients:    make(map[types.PublicKey]*serverClient),
	}
}

func (s *Server) IsConnected(pub types.PublicKey) bool {
	s.mu.RLock()
	_, ok := s.clients[pub]
	s.mu.RUnlock()
	return ok
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), UpgradeProto) {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return
	}
	authHdr := r.Header.Get("X-Wanghole-Auth")
	if authHdr == "" {
		http.Error(w, "missing auth header", http.StatusUnauthorized)
		return
	}
	var auth types.SignedAuth
	if err := json.Unmarshal([]byte(authHdr), &auth); err != nil {
		http.Error(w, "invalid auth header", http.StatusBadRequest)
		return
	}
	if err := crypto.VerifySignedAuth(auth, "relay", time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if s.authorize != nil {
		if err := s.authorize(auth.PublicKey, auth.SigningKey); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
		}
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: " + UpgradeProto + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		_ = conn.Close()
		return
	}

	client := &serverClient{
		pub:    auth.PublicKey,
		gen:    s.nextGen.Add(1),
		conn:   conn,
		sendCh: make(chan []byte, 256),
		done:   make(chan struct{}),
	}

	s.mu.Lock()
	prev := s.clients[auth.PublicKey]
	s.clients[auth.PublicKey] = client
	s.mu.Unlock()
	if prev != nil {
		prev.close()
	}
	if s.onPresence != nil {
		s.onPresence(auth.PublicKey, true)
	}

	go s.writeLoop(client)
	s.readLoop(client, brw.Reader)

	client.close()
	s.mu.Lock()
	cur := s.clients[auth.PublicKey]
	stillHere := cur != nil && cur.gen != client.gen
	if !stillHere {
		delete(s.clients, auth.PublicKey)
	}
	s.mu.Unlock()
	if !stillHere && s.onPresence != nil {
		s.onPresence(auth.PublicKey, false)
	}
}

func (s *Server) writeLoop(c *serverClient) {
	defer c.close()
	for {
		select {
		case <-c.done:
			return
		case raw := <-c.sendCh:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.conn.Write(raw); err != nil {
				return
			}
		}
	}
}

func (s *Server) readLoop(c *serverClient, r io.Reader) {
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		ft, payload, err := readFrame(r)
		if err != nil {
			return
		}
		switch ft {
		case framePing:
			pong := encodeFrame(framePong, payload)
			select {
			case c.sendCh <- pong:
			default:
			}
		case frameSendPacket:
			if len(payload) <= types.KeySize {
				continue
			}
			var dstPub types.PublicKey
			copy(dstPub[:], payload[:types.KeySize])
			pkt := payload[types.KeySize:]

			s.mu.RLock()
			dst := s.clients[dstPub]
			s.mu.RUnlock()
			if dst == nil {
				continue
			}

			deliverBody := make([]byte, types.KeySize+len(pkt))
			copy(deliverBody[:types.KeySize], c.pub[:])
			copy(deliverBody[types.KeySize:], pkt)
			raw := encodeFrame(frameRecvPacket, deliverBody)
			select {
			case dst.sendCh <- raw:
			default:
				// Drop under backpressure so slow receivers cannot stall senders.
			}
		}
	}
}

// Client maintains a persistent outbound relay stream to wanghole-server.
type Client struct {
	serverURL string
	id        *crypto.Identity
	onPacket  func(src types.PublicKey, pkt []byte)
	tlsConfig *tls.Config

	mu     sync.RWMutex
	conn   net.Conn
	sendCh chan []byte
	online atomic.Bool
}

func NewClient(serverURL string, id *crypto.Identity, onPacket func(src types.PublicKey, pkt []byte)) *Client {
	return &Client{
		serverURL: strings.TrimRight(serverURL, "/"),
		id:        id,
		onPacket:  onPacket,
	}
}

func (c *Client) SetTLSConfig(cfg *tls.Config) {
	c.tlsConfig = cfg
}

func (c *Client) Online() bool {
	return c.online.Load()
}

func (c *Client) Send(dst types.PublicKey, pkt []byte) error {
	if len(pkt)+types.KeySize > maxFramePayload {
		return errors.New("packet too large for relay frame")
	}
	body := make([]byte, types.KeySize+len(pkt))
	copy(body[:types.KeySize], dst[:])
	copy(body[types.KeySize:], pkt)
	raw := encodeFrame(frameSendPacket, body)

	c.mu.RLock()
	ch := c.sendCh
	c.mu.RUnlock()
	if ch == nil {
		return errors.New("relay offline")
	}
	select {
	case ch <- raw:
		return nil
	default:
		return errors.New("relay send buffer full")
	}
}

func (c *Client) Run(ctx context.Context) {
	backoff := 150 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		_ = c.connectOnce(ctx)
		c.online.Store(false)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > 5*time.Second {
			backoff = 150 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 3*time.Second {
			backoff *= 2
		}
	}
}

func (c *Client) connectOnce(ctx context.Context) error {
	u, err := url.Parse(c.serverURL + "/relay")
	if err != nil {
		return err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	var d net.Dialer
	d.Timeout = 5 * time.Second
	rawConn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return err
	}
	conn := rawConn
	if u.Scheme == "https" {
		tcfg := &tls.Config{
			ServerName: u.Hostname(),
			NextProtos: []string{"http/1.1"},
		}
		if c.tlsConfig != nil {
			tcfg = c.tlsConfig.Clone()
			if tcfg.ServerName == "" {
				tcfg.ServerName = u.Hostname()
			}
			tcfg.NextProtos = []string{"http/1.1"}
		}
		tlsConn := tls.Client(rawConn, tcfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return err
		}
		conn = tlsConn
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	authBytes, err := json.Marshal(c.id.SignAuth("relay"))
	if err != nil {
		return err
	}
	path := u.RequestURI()
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-Wanghole-Auth: %s\r\n\r\n",
		path, u.Host, UpgradeProto, string(authBytes),
	)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		return err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return fmt.Errorf("relay upgrade rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	_ = conn.SetDeadline(time.Time{})

	sendCh := make(chan []byte, 256)
	c.mu.Lock()
	c.conn = conn
	c.sendCh = sendCh
	c.mu.Unlock()
	c.online.Store(true)

	defer func() {
		c.online.Store(false)
		c.mu.Lock()
		if c.sendCh == sendCh {
			c.conn = nil
			c.sendCh = nil
		}
		c.mu.Unlock()
	}()

	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				ping := encodeFrame(framePing, []byte("ka"))
				select {
				case sendCh <- ping:
				default:
				}
			case raw := <-sendCh:
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := conn.Write(raw); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		ft, payload, err := readFrame(br)
		if err != nil {
			return err
		}
		if ft == frameRecvPacket && len(payload) > types.KeySize {
			var src types.PublicKey
			copy(src[:], payload[:types.KeySize])
			pkt := make([]byte, len(payload)-types.KeySize)
			copy(pkt, payload[types.KeySize:])
			if c.onPacket != nil {
				c.onPacket(src, pkt)
			}
		}
	}
}

func encodeFrame(ft byte, payload []byte) []byte {
	out := make([]byte, 3+len(payload))
	out[0] = ft
	binary.BigEndian.PutUint16(out[1:3], uint16(len(payload)))
	copy(out[3:], payload)
	return out
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	var payload []byte
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}
