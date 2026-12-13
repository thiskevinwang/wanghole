package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/thiskevinwang/wanghole/internal/crypto"
	"github.com/thiskevinwang/wanghole/internal/types"
)

const UpgradeProto = "wanghole-tunnel/1"

type AuthorizeNodeFunc func(pub types.PublicKey, signPub types.SigningPublicKey, authKey string) error

type ServerConfig struct {
	BaseDomain  string // Optional base domain, e.g. "tunnel.example.com"
	PublicHost  string // Host/port used to format returned URLs, e.g. "localhost:8080"
	PublicProto string // "http" or "https" (defaults to "http")
	TCPBindHost string // Bind host for TCP tunnels (defaults to "0.0.0.0")
	Authorize   AuthorizeNodeFunc
}

type Server struct {
	cfg ServerConfig

	mu          sync.RWMutex
	httpTunnels map[string]*httpEntry
	tcpTunnels  map[string]*tcpEntry
}

type httpEntry struct {
	id        string
	owner     types.PublicKey
	subdomain string
	publicURL string
	session   *yamux.Session
	proxy     *httputil.ReverseProxy
	startedAt time.Time
}

type tcpEntry struct {
	id        string
	owner     types.PublicKey
	port      int
	publicURL string
	listener  net.Listener
	session   *yamux.Session
	startedAt time.Time
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.PublicProto == "" {
		cfg.PublicProto = "http"
	}
	return &Server{
		cfg:         cfg,
		httpTunnels: make(map[string]*httpEntry),
		tcpTunnels:  make(map[string]*tcpEntry),
	}
}

func (s *Server) ActiveTunnels() []types.ActiveTunnel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]types.ActiveTunnel, 0, len(s.httpTunnels)+len(s.tcpTunnels))
	for _, e := range s.httpTunnels {
		out = append(out, types.ActiveTunnel{
			ID:        e.id,
			Mode:      types.TunnelHTTP,
			Subdomain: e.subdomain,
			PublicURL: e.publicURL,
			StartedAt: e.startedAt,
		})
	}
	for _, e := range s.tcpTunnels {
		out = append(out, types.ActiveTunnel{
			ID:         e.id,
			Mode:       types.TunnelTCP,
			RemotePort: e.port,
			PublicURL:  e.publicURL,
			StartedAt:  e.startedAt,
		})
	}
	return out
}

// MatchSubdomain extracts an active HTTP tunnel subdomain from the request Host header, if any.
func (s *Server) MatchSubdomain(hostHdr string) string {
	host := strings.ToLower(strings.TrimSpace(hostHdr))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return ""
	}

	var candidate string
	base := strings.ToLower(strings.TrimSuffix(s.cfg.BaseDomain, "."))
	if base != "" && strings.HasSuffix(host, "."+base) {
		sub := strings.TrimSuffix(host, "."+base)
		if !strings.Contains(sub, ".") {
			candidate = sub
		}
	} else if strings.HasSuffix(host, ".localhost") {
		sub := strings.TrimSuffix(host, ".localhost")
		if !strings.Contains(sub, ".") {
			candidate = sub
		}
	} else if parts := strings.Split(host, "."); len(parts) >= 2 && net.ParseIP(host) == nil {
		candidate = parts[0]
	}

	if candidate == "" {
		return ""
	}
	s.mu.RLock()
	_, ok := s.httpTunnels[candidate]
	s.mu.RUnlock()
	if !ok {
		return ""
	}
	return candidate
}

// ServeIngress routes an incoming public HTTP request to the matching client tunnel.
func (s *Server) ServeIngress(w http.ResponseWriter, r *http.Request, subdomain string) {
	s.mu.RLock()
	entry := s.httpTunnels[strings.ToLower(subdomain)]
	s.mu.RUnlock()
	if entry == nil {
		http.Error(w, fmt.Sprintf("wanghole tunnel %q not active", subdomain), http.StatusNotFound)
		return
	}
	entry.proxy.ServeHTTP(w, r)
}

// ServeUpgrade handles `GET /tunnel` upgrade connections from wanghole clients.
func (s *Server) ServeUpgrade(w http.ResponseWriter, r *http.Request) {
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
	if err := crypto.VerifySignedAuth(auth, "tunnel", time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if s.cfg.Authorize != nil {
		authKey := r.Header.Get("X-Wanghole-Auth-Key")
		if err := s.cfg.Authorize(auth.PublicKey, auth.SigningKey, authKey); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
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
	defer conn.Close()

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: " + UpgradeProto + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var reg types.TunnelRegistration
	if err := readJSONFrame(brw.Reader, &reg); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	bconn := newBufferedConn(conn, brw.Reader)

	switch reg.Mode {
	case types.TunnelHTTP:
		s.serveHTTPTunnel(bconn, auth.PublicKey, reg, r.Host)
	case types.TunnelTCP:
		s.serveTCPTunnel(bconn, auth.PublicKey, reg, r.Host)
	default:
		_ = writeJSONFrame(bconn, types.TunnelRegistrationAck{
			OK:    false,
			Error: fmt.Sprintf("unsupported tunnel mode %q", reg.Mode),
		})
	}
}

func (s *Server) serveHTTPTunnel(conn net.Conn, owner types.PublicKey, reg types.TunnelRegistration, reqHost string) {
	sub := sanitizeSubdomain(reg.Subdomain)
	if reg.Subdomain != "" && sub == "" {
		_ = writeJSONFrame(conn, types.TunnelRegistrationAck{
			OK:    false,
			Error: "invalid subdomain: use lowercase letters, digits, and hyphens",
		})
		return
	}
	if sub == "" {
		sub = randomSlug()
	}

	tunnelID := randomID()
	pubURL := s.formatHTTPURL(sub, reqHost)

	// Check ownership and reserve subdomain before starting yamux.
	s.mu.Lock()
	if existing, exists := s.httpTunnels[sub]; exists && existing.owner != owner {
		s.mu.Unlock()
		_ = writeJSONFrame(conn, types.TunnelRegistrationAck{
			OK:    false,
			Error: fmt.Sprintf("subdomain %q is already in use by another node", sub),
		})
		return
	}
	s.mu.Unlock()

	if err := writeJSONFrame(conn, types.TunnelRegistrationAck{
		OK:        true,
		TunnelID:  tunnelID,
		Subdomain: sub,
		PublicURL: pubURL,
	}); err != nil {
		return
	}

	ymux, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		return
	}
	defer ymux.Close()

	targetURL, _ := url.Parse("http://wanghole.local")
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return ymux.Open()
		},
		MaxIdleConns:        64,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	defer transport.CloseIdleConnections()

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, fmt.Sprintf("wanghole tunnel upstream unreachable: %v", err), http.StatusBadGateway)
		},
	}

	entry := &httpEntry{
		id:        tunnelID,
		owner:     owner,
		subdomain: sub,
		publicURL: pubURL,
		session:   ymux,
		proxy:     proxy,
		startedAt: time.Now(),
	}

	s.mu.Lock()
	prev := s.httpTunnels[sub]
	s.httpTunnels[sub] = entry
	s.mu.Unlock()
	if prev != nil && prev.session != nil {
		_ = prev.session.Close()
	}

	<-ymux.CloseChan()

	s.mu.Lock()
	if cur := s.httpTunnels[sub]; cur == entry {
		delete(s.httpTunnels, sub)
	}
	s.mu.Unlock()
}

func (s *Server) serveTCPTunnel(conn net.Conn, owner types.PublicKey, reg types.TunnelRegistration, reqHost string) {
	if reg.RemotePort < 0 || reg.RemotePort > 65535 {
		_ = writeJSONFrame(conn, types.TunnelRegistrationAck{
			OK:    false,
			Error: "remote_port must be between 0 and 65535",
		})
		return
	}
	bindHost := s.cfg.TCPBindHost
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", bindHost, reg.RemotePort))
	if err != nil {
		_ = writeJSONFrame(conn, types.TunnelRegistrationAck{
			OK:    false,
			Error: fmt.Sprintf("bind tcp port %d failed: %v", reg.RemotePort, err),
		})
		return
	}
	defer ln.Close()

	actualPort := ln.Addr().(*net.TCPAddr).Port
	tunnelID := randomID()
	pubHost := s.publicHostname(reqHost)
	pubURL := fmt.Sprintf("tcp://%s:%d", pubHost, actualPort)

	if err := writeJSONFrame(conn, types.TunnelRegistrationAck{
		OK:         true,
		TunnelID:   tunnelID,
		RemotePort: actualPort,
		PublicURL:  pubURL,
	}); err != nil {
		return
	}

	ymux, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		return
	}
	defer ymux.Close()

	entry := &tcpEntry{
		id:        tunnelID,
		owner:     owner,
		port:      actualPort,
		publicURL: pubURL,
		listener:  ln,
		session:   ymux,
		startedAt: time.Now(),
	}
	s.mu.Lock()
	s.tcpTunnels[tunnelID] = entry
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.tcpTunnels, tunnelID)
		s.mu.Unlock()
	}()

	go func() {
		<-ymux.CloseChan()
		_ = ln.Close()
	}()

	for {
		inConn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			stream, err := ymux.Open()
			if err != nil {
				return
			}
			defer stream.Close()
			pipeBidirectional(c, newHalfCloseConn(stream))
		}(inConn)
	}
}

func (s *Server) publicHostname(reqHost string) string {
	h := s.cfg.PublicHost
	if h == "" {
		h = reqHost
	}
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		return hostOnly
	}
	if h == "" {
		return "localhost"
	}
	return h
}

func (s *Server) formatHTTPURL(sub, reqHost string) string {
	hostPort := s.cfg.PublicHost
	if hostPort == "" {
		hostPort = reqHost
	}
	host := hostPort
	port := ""
	if h, p, err := net.SplitHostPort(hostPort); err == nil {
		host = h
		port = p
	}
	portSuffix := ""
	if port != "" && !((s.cfg.PublicProto == "http" && port == "80") || (s.cfg.PublicProto == "https" && port == "443")) {
		portSuffix = ":" + port
	}

	if s.cfg.BaseDomain != "" {
		return fmt.Sprintf("%s://%s.%s%s", s.cfg.PublicProto, sub, strings.TrimSuffix(s.cfg.BaseDomain, "."), portSuffix)
	}
	if host == "" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" || host == "localhost" {
		return fmt.Sprintf("%s://%s.localhost%s", s.cfg.PublicProto, sub, portSuffix)
	}
	if net.ParseIP(host) != nil {
		return fmt.Sprintf("%s://%s%s/_tunnel/%s/", s.cfg.PublicProto, host, portSuffix, sub)
	}
	return fmt.Sprintf("%s://%s.%s%s", s.cfg.PublicProto, sub, host, portSuffix)
}

// ClientOptions configures an outbound reverse tunnel from a wanghole node to wanghole-server.
type ClientOptions struct {
	ServerURL   string
	Identity    *crypto.Identity
	AuthKey     string
	TLSConfig   *tls.Config
	Mode        types.TunnelMode
	Subdomain   string
	RemotePort  int
	LocalTarget string
	OnReady     func(info types.ActiveTunnel)
}

// RunClient connects a single reverse tunnel and automatically reconnects until ctx is canceled.
func RunClient(ctx context.Context, opts ClientOptions) error {
	localTarget := NormalizeLocalTarget(opts.LocalTarget)
	backoff := 200 * time.Millisecond

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		started := time.Now()
		ack, fatal, err := connectClientOnce(ctx, opts, localTarget)
		if fatal {
			return err
		}
		_ = ack
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(started) > 5*time.Second {
			backoff = 200 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 3*time.Second {
			backoff *= 2
		}
	}
}

// NormalizeLocalTarget turns "3000", ":3000", or "http://localhost:3000" into "127.0.0.1:3000".
func NormalizeLocalTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	}
	if strings.HasPrefix(s, ":") {
		return "127.0.0.1" + s
	}
	if !strings.Contains(s, ":") {
		return "127.0.0.1:" + s
	}
	return s
}

func connectClientOnce(ctx context.Context, opts ClientOptions, localTarget string) (*types.TunnelRegistrationAck, bool, error) {
	base := strings.TrimRight(opts.ServerURL, "/")
	u, err := url.Parse(base + "/tunnel")
	if err != nil {
		return nil, true, err
	}
	dialHost := u.Host
	if !strings.Contains(dialHost, ":") {
		if u.Scheme == "https" {
			dialHost += ":443"
		} else {
			dialHost += ":80"
		}
	}

	var d net.Dialer
	d.Timeout = 5 * time.Second
	rawConn, err := d.DialContext(ctx, "tcp", dialHost)
	if err != nil {
		return nil, false, err
	}
	conn := rawConn
	if u.Scheme == "https" {
		tcfg := &tls.Config{
			ServerName: u.Hostname(),
			NextProtos: []string{"http/1.1"},
		}
		if opts.TLSConfig != nil {
			tcfg = opts.TLSConfig.Clone()
			if tcfg.ServerName == "" {
				tcfg.ServerName = u.Hostname()
			}
			tcfg.NextProtos = []string{"http/1.1"}
		}
		tlsConn := tls.Client(rawConn, tcfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, false, err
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

	authBytes, err := json.Marshal(opts.Identity.SignAuth("tunnel"))
	if err != nil {
		return nil, true, err
	}
	authKeyHdr := ""
	if opts.AuthKey != "" {
		authKeyHdr = "X-Wanghole-Auth-Key: " + opts.AuthKey + "\r\n"
	}
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-Wanghole-Auth: %s\r\n%s\r\n",
		u.RequestURI(), u.Host, UpgradeProto, string(authBytes), authKeyHdr,
	)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, false, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		msg := strings.TrimSpace(string(body))
		fatal := resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest
		return nil, fatal, fmt.Errorf("tunnel upgrade rejected (%d): %s", resp.StatusCode, msg)
	}

	reg := types.TunnelRegistration{
		Auth:        opts.Identity.SignAuth("tunnel"),
		Mode:        opts.Mode,
		Subdomain:   opts.Subdomain,
		RemotePort:  opts.RemotePort,
		LocalTarget: localTarget,
	}
	if err := writeJSONFrame(conn, reg); err != nil {
		return nil, false, err
	}
	var ack types.TunnelRegistrationAck
	if err := readJSONFrame(br, &ack); err != nil {
		return nil, false, err
	}
	_ = conn.SetDeadline(time.Time{})

	if !ack.OK {
		return &ack, true, errors.New(ack.Error)
	}

	// Preserve subdomain / port across reconnects if server auto-assigned one.
	if opts.Mode == types.TunnelHTTP && opts.Subdomain == "" {
		opts.Subdomain = ack.Subdomain
	}
	if opts.Mode == types.TunnelTCP && opts.RemotePort == 0 {
		opts.RemotePort = ack.RemotePort
	}

	if opts.OnReady != nil {
		opts.OnReady(types.ActiveTunnel{
			ID:          ack.TunnelID,
			Mode:        opts.Mode,
			Subdomain:   ack.Subdomain,
			RemotePort:  ack.RemotePort,
			LocalTarget: localTarget,
			PublicURL:   ack.PublicURL,
			StartedAt:   time.Now(),
		})
	}

	bconn := newBufferedConn(conn, br)
	ymux, err := yamux.Client(bconn, yamuxConfig())
	if err != nil {
		return &ack, false, err
	}
	defer ymux.Close()

	for {
		stream, err := ymux.Accept()
		if err != nil {
			return &ack, false, err
		}
		go handleLocalForward(stream, localTarget, opts.Mode == types.TunnelTCP)
	}
}

func handleLocalForward(stream net.Conn, localTarget string, halfCloseFraming bool) {
	defer stream.Close()
	localConn, err := net.DialTimeout("tcp", localTarget, 3*time.Second)
	if err != nil {
		return
	}
	defer localConn.Close()
	remote := stream
	if halfCloseFraming {
		remote = newHalfCloseConn(stream)
	}
	pipeBidirectional(remote, localConn)
}

func pipeBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}

const (
	hcData byte = 0x01
	hcFIN  byte = 0x02
)

// halfCloseConn adds TCP half-close (CloseWrite / FIN) framing on top of a yamux.Stream.
type halfCloseConn struct {
	net.Conn
	rmu     sync.Mutex
	rem     []byte
	sawEOF  bool
	wmu     sync.Mutex
	sentFIN bool
}

func newHalfCloseConn(c net.Conn) net.Conn {
	return &halfCloseConn{Conn: c}
}

func (h *halfCloseConn) Read(p []byte) (int, error) {
	h.rmu.Lock()
	defer h.rmu.Unlock()

	if len(h.rem) > 0 {
		n := copy(p, h.rem)
		h.rem = h.rem[n:]
		return n, nil
	}
	if h.sawEOF {
		return 0, io.EOF
	}
	for {
		var hdr [3]byte
		if _, err := io.ReadFull(h.Conn, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[1:3]))
		switch hdr[0] {
		case hcFIN:
			h.sawEOF = true
			return 0, io.EOF
		case hcData:
			if n == 0 {
				continue
			}
			if len(p) >= n {
				return io.ReadFull(h.Conn, p[:n])
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(h.Conn, buf); err != nil {
				return 0, err
			}
			copied := copy(p, buf)
			h.rem = buf[copied:]
			return copied, nil
		default:
			return 0, errors.New("invalid tcp tunnel stream frame")
		}
	}
}

func (h *halfCloseConn) Write(p []byte) (int, error) {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	if h.sentFIN {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 32768 {
			chunk = chunk[:32768]
		}
		var hdr [3]byte
		hdr[0] = hcData
		binary.BigEndian.PutUint16(hdr[1:3], uint16(len(chunk)))
		if _, err := h.Conn.Write(hdr[:]); err != nil {
			return total, err
		}
		n, err := h.Conn.Write(chunk)
		total += n
		if err != nil {
			return total, err
		}
		p = p[len(chunk):]
	}
	return total, nil
}

func (h *halfCloseConn) CloseWrite() error {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	if h.sentFIN {
		return nil
	}
	h.sentFIN = true
	_, err := h.Conn.Write([]byte{hcFIN, 0, 0})
	return err
}

func yamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 20 * time.Second
	cfg.LogOutput = io.Discard
	return cfg
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func newBufferedConn(c net.Conn, br *bufio.Reader) net.Conn {
	if br != nil && br.Buffered() > 0 {
		buf := make([]byte, br.Buffered())
		n, _ := io.ReadFull(br, buf)
		return &bufferedConn{
			Conn: c,
			r:    io.MultiReader(strings.NewReader(string(buf[:n])), c),
		}
	}
	return c
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func writeJSONFrame(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readJSONFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 1<<20 {
		return fmt.Errorf("invalid frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

func sanitizeSubdomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 0 || len(s) > 63 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c == '-' && i > 0 && i < len(s)-1)
		if !valid {
			return ""
		}
	}
	return s
}

var (
	adjectives = []string{"amber", "brisk", "calm", "clear", "crisp", "dawn", "fast", "keen", "lucid", "quiet", "solar", "swift"}
	nouns      = []string{"badger", "comet", "falcon", "fjord", "harbor", "heron", "lynx", "otter", "pine", "quartz", "raven", "spruce"}
)

func randomSlug() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	adj := adjectives[int(b[0])%len(adjectives)]
	noun := nouns[int(b[1])%len(nouns)]
	num := (int(b[2])<<8 | int(b[3])) % 900
	return fmt.Sprintf("%s-%s-%d", adj, noun, 100+num)
}

func randomID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
