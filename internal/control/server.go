package control

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thiskevinwang/wanghole/internal/crypto"
	"github.com/thiskevinwang/wanghole/internal/relay"
	"github.com/thiskevinwang/wanghole/internal/tunnel"
	"github.com/thiskevinwang/wanghole/internal/types"
	"github.com/thiskevinwang/wanghole/internal/wire"
)

var DefaultCIDR = netip.MustParsePrefix("100.64.0.0/10")

type Config struct {
	StatePath      string
	CIDR           netip.Prefix
	RequireAuthKey bool
	DisableMesh    bool
	DisableTunnels bool
	AdminToken     string
	TunnelDomain   string
	PublicHost     string
	PublicProto    string
	TCPBindHost    string
	STUNUDPPort    int
}

type persistedState struct {
	Version       uint64                                      `json:"version"`
	AdminToken    string                                      `json:"admin_token"`
	NextHost      uint32                                      `json:"next_host"`
	Nodes         []*types.Peer                               `json:"nodes"`
	TunnelClients map[types.PublicKey]types.SigningPublicKey  `json:"tunnel_clients,omitempty"`
	AuthKeys      map[string]*types.AuthKeyInfo               `json:"auth_keys"`
}

type Server struct {
	cfg     Config
	relay   *relay.Server
	tunnels *tunnel.Server
	mux     *http.ServeMux

	mu            sync.Mutex
	version       uint64
	adminToken    string
	nextHost      uint32
	nodes         map[types.PublicKey]*types.Peer
	tunnelClients map[types.PublicKey]types.SigningPublicKey
	ipIndex       map[netip.Addr]types.PublicKey
	nameIndex     map[string]types.PublicKey
	authKeys      map[string]*types.AuthKeyInfo
	waitCh        chan struct{}
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.DisableMesh && cfg.DisableTunnels {
		return nil, errors.New("at least one capability must be enabled (mesh or tunnels)")
	}
	if !cfg.CIDR.IsValid() {
		cfg.CIDR = DefaultCIDR
	}
	cfg.CIDR = cfg.CIDR.Masked()
	if !cfg.CIDR.Addr().Is4() {
		return nil, errors.New("CIDR must be an IPv4 prefix")
	}

	s := &Server{
		cfg:           cfg,
		version:       1,
		nextHost:      1,
		nodes:         make(map[types.PublicKey]*types.Peer),
		tunnelClients: make(map[types.PublicKey]types.SigningPublicKey),
		ipIndex:       make(map[netip.Addr]types.PublicKey),
		nameIndex:     make(map[string]types.PublicKey),
		authKeys:      make(map[string]*types.AuthKeyInfo),
		waitCh:        make(chan struct{}),
	}

	if cfg.StatePath != "" {
		if err := s.loadState(cfg.StatePath); err != nil {
			return nil, err
		}
	}
	if cfg.AdminToken != "" {
		s.adminToken = cfg.AdminToken
	} else if s.adminToken == "" {
		s.adminToken = generateToken("wha_")
		if cfg.StatePath != "" {
			_ = s.saveStateLocked()
		}
	}

	s.relay = relay.NewServer(s.authorizeMeshNode, s.onRelayPresence)
	s.tunnels = tunnel.NewServer(tunnel.ServerConfig{
		BaseDomain:  cfg.TunnelDomain,
		PublicHost:  cfg.PublicHost,
		PublicProto: cfg.PublicProto,
		TCPBindHost: cfg.TCPBindHost,
		Authorize:   s.authorizeTunnelClient,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /api/v1/admin/status", s.handleAdminStatus)
	mux.HandleFunc("POST /api/v1/admin/keys", s.handleCreateAuthKey)

	if cfg.DisableMesh {
		meshOff := func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusForbidden, "private mesh VPN is disabled on this server")
		}
		mux.HandleFunc("POST /api/v1/register", meshOff)
		mux.HandleFunc("POST /api/v1/endpoints", meshOff)
		mux.HandleFunc("GET /api/v1/netmap/watch", meshOff)
		mux.HandleFunc("GET /relay", meshOff)
	} else {
		mux.HandleFunc("POST /api/v1/register", s.handleRegister)
		mux.HandleFunc("POST /api/v1/endpoints", s.handleEndpoints)
		mux.HandleFunc("GET /api/v1/netmap/watch", s.handleWatchNetMap)
		mux.Handle("GET /relay", s.relay)
	}

	if cfg.DisableTunnels {
		mux.HandleFunc("GET /tunnel", func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusForbidden, "tunnels are disabled on this server")
		})
	} else {
		mux.HandleFunc("GET /tunnel", s.tunnels.ServeUpgrade)
	}
	s.mux = mux

	return s, nil
}

func (s *Server) AdminToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adminToken
}

func (s *Server) SetSTUNUDPPort(port int) {
	s.mu.Lock()
	s.cfg.STUNUDPPort = port
	s.mu.Unlock()
}

func (s *Server) Tunnels() *tunnel.Server {
	return s.tunnels
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.DisableTunnels {
		// Path-based tunnel ingress fallback: /_tunnel/<subdomain>/...
		if strings.HasPrefix(r.URL.Path, "/_tunnel/") {
			rest := strings.TrimPrefix(r.URL.Path, "/_tunnel/")
			sub, tail, found := strings.Cut(rest, "/")
			if sub != "" {
				r2 := r.Clone(r.Context())
				if found {
					r2.URL.Path = "/" + tail
				} else {
					r2.URL.Path = "/"
				}
				r2.URL.RawPath = ""
				s.tunnels.ServeIngress(w, r2, sub)
				return
			}
		}

		// Host-based tunnel ingress (skipped for explicit wanghole control/upgrade traffic).
		if r.Header.Get("X-Wanghole-Control") == "" &&
			!strings.EqualFold(r.Header.Get("Upgrade"), relay.UpgradeProto) &&
			!strings.EqualFold(r.Header.Get("Upgrade"), tunnel.UpgradeProto) {
			if sub := s.tunnels.MatchSubdomain(r.Host); sub != "" {
				s.tunnels.ServeIngress(w, r, sub)
				return
			}
		}
	}

	s.mux.ServeHTTP(w, r)
}

// ServeSTUN responds to UDP STUN reflexive endpoint discovery packets until ctx is canceled.
func (s *Server) ServeSTUN(ctx context.Context, conn net.PacketConn) error {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	var buf [512]byte
	for {
		n, addr, err := conn.ReadFrom(buf[:])
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		tx, err := wire.DecodeSTUNReq(buf[:n])
		if err != nil {
			continue
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		ap := udpAddr.AddrPort()
		if ap.Addr().Is4In6() {
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		resp, err := wire.EncodeSTUNResp(tx, ap)
		if err != nil {
			continue
		}
		_, _ = conn.WriteTo(resp, addr)
	}
}

func (s *Server) authorizeMeshNode(pub types.PublicKey, signPub types.SigningPublicKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	peer, exists := s.nodes[pub]
	if !exists {
		return errors.New("node not registered")
	}
	if peer.SigningKey != signPub {
		return errors.New("signing key mismatch for registered node")
	}
	peer.LastSeen = time.Now()
	return nil
}

// authorizeTunnelClient pins (PublicKey, SigningKey) independently of mesh VIP registration so
// tunnel-only servers (--enable-mesh=false) never allocate mesh state or expose peer NetMaps.
func (s *Server) authorizeTunnelClient(pub types.PublicKey, signPub types.SigningPublicKey, authKey string) error {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if peer, exists := s.nodes[pub]; exists {
		if peer.SigningKey != signPub {
			return errors.New("signing key mismatch for registered node")
		}
		peer.LastSeen = now
		return nil
	}
	if boundSign, exists := s.tunnelClients[pub]; exists {
		if boundSign != signPub {
			return errors.New("signing key mismatch for registered tunnel identity")
		}
		return nil
	}
	if s.cfg.RequireAuthKey {
		if err := s.consumeAuthKeyLocked(authKey, now); err != nil {
			return err
		}
	}
	s.tunnelClients[pub] = signPub
	_ = s.saveStateLocked()
	return nil
}

func (s *Server) onRelayPresence(pub types.PublicKey, online bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	peer, exists := s.nodes[pub]
	if !exists {
		return
	}
	if peer.Online != online {
		peer.Online = online
		peer.LastSeen = time.Now()
		s.bumpLocked()
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req types.RegisterRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("decode request: %v", err))
		return
	}
	now := time.Now()
	if err := crypto.VerifySignedAuth(req.Auth, "register", now); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	peer, exists := s.nodes[req.Auth.PublicKey]
	if exists {
		if peer.SigningKey != req.Auth.SigningKey {
			writeError(w, http.StatusForbidden, "public key already bound to a different signing key")
			return
		}
	} else {
		if s.cfg.RequireAuthKey {
			if err := s.consumeAuthKeyLocked(req.AuthKey, now); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		vip, err := s.allocVIPLocked()
		if err != nil {
			writeError(w, http.StatusInsufficientStorage, err.Error())
			return
		}
		name := s.allocUniqueNameLocked(req.Name, req.Auth.PublicKey)
		peer = &types.Peer{
			PublicKey:  req.Auth.PublicKey,
			SigningKey: req.Auth.SigningKey,
			Name:       name,
			VIP:        vip,
		}
		s.nodes[peer.PublicKey] = peer
		s.ipIndex[vip] = peer.PublicKey
		s.nameIndex[name] = peer.PublicKey
	}

	changed := !exists
	if req.Name != "" {
		desired := sanitizeNodeName(req.Name)
		if desired != "" && desired != peer.Name {
			newName := s.allocUniqueNameLocked(desired, peer.PublicKey)
			if newName != peer.Name {
				delete(s.nameIndex, peer.Name)
				peer.Name = newName
				s.nameIndex[newName] = peer.PublicKey
				changed = true
			}
		}
	}
	cleanEPs := dedupeEndpoints(req.Endpoints)
	if len(cleanEPs) > 0 && !slices.Equal(peer.Endpoints, cleanEPs) {
		peer.Endpoints = cleanEPs
		changed = true
	}
	if s.relay.IsConnected(peer.PublicKey) && !peer.Online {
		peer.Online = true
		changed = true
	}
	peer.LastSeen = now

	if changed {
		s.bumpLocked()
		_ = s.saveStateLocked()
	}

	nm := s.buildNetMapLocked(peer.PublicKey)
	writeJSON(w, http.StatusOK, types.RegisterResponse{NetMap: nm})
}

func (s *Server) handleEndpoints(w http.ResponseWriter, r *http.Request) {
	var req types.EndpointUpdateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now()
	if err := crypto.VerifySignedAuth(req.Auth, "endpoints", now); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	peer, exists := s.nodes[req.Auth.PublicKey]
	if !exists || peer.SigningKey != req.Auth.SigningKey {
		writeError(w, http.StatusForbidden, "unregistered node")
		return
	}
	peer.LastSeen = now
	clean := dedupeEndpoints(req.Endpoints)
	if !slices.Equal(peer.Endpoints, clean) {
		peer.Endpoints = clean
		s.bumpLocked()
		_ = s.saveStateLocked()
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": s.version})
}

func (s *Server) handleWatchNetMap(w http.ResponseWriter, r *http.Request) {
	authHdr := r.Header.Get("X-Wanghole-Auth")
	if authHdr == "" {
		writeError(w, http.StatusUnauthorized, "missing X-Wanghole-Auth header")
		return
	}
	var auth types.SignedAuth
	if err := json.Unmarshal([]byte(authHdr), &auth); err != nil {
		writeError(w, http.StatusBadRequest, "invalid auth header")
		return
	}
	if err := crypto.VerifySignedAuth(auth, "watch", time.Now()); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)

	s.mu.Lock()
	peer, exists := s.nodes[auth.PublicKey]
	if !exists || peer.SigningKey != auth.SigningKey {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "unregistered node")
		return
	}
	peer.LastSeen = time.Now()
	if s.version > after {
		nm := s.buildNetMapLocked(auth.PublicKey)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, nm)
		return
	}
	waitCh := s.waitCh
	s.mu.Unlock()

	timer := time.NewTimer(25 * time.Second)
	defer timer.Stop()

	select {
	case <-r.Context().Done():
		return
	case <-waitCh:
	case <-timer.C:
	}

	s.mu.Lock()
	if _, ok := s.nodes[auth.PublicKey]; !ok {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "node removed")
		return
	}
	nm := s.buildNetMapLocked(auth.PublicKey)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, nm)
}

type AdminStatusResponse struct {
	Version        uint64               `json:"version"`
	CIDR           string               `json:"cidr"`
	MeshEnabled    bool                 `json:"mesh_enabled"`
	TunnelsEnabled bool                 `json:"tunnels_enabled"`
	RequireAuthKey bool                 `json:"require_auth_key"`
	Nodes          []types.Peer         `json:"nodes"`
	Tunnels        []types.ActiveTunnel `json:"tunnels"`
	AuthKeys       []types.AuthKeyInfo  `json:"auth_keys"`
}

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdminAuth(w, r) {
		return
	}
	s.mu.Lock()
	nodes := make([]types.Peer, 0, len(s.nodes))
	for _, p := range s.nodes {
		cp := *p
		cp.Endpoints = slices.Clone(p.Endpoints)
		nodes = append(nodes, cp)
	}
	keys := make([]types.AuthKeyInfo, 0, len(s.authKeys))
	for _, k := range s.authKeys {
		keys = append(keys, *k)
	}
	ver := s.version
	s.mu.Unlock()

	slices.SortFunc(nodes, func(a, b types.Peer) int {
		return a.VIP.Compare(b.VIP)
	})
	writeJSON(w, http.StatusOK, AdminStatusResponse{
		Version:        ver,
		CIDR:           s.cfg.CIDR.String(),
		MeshEnabled:    !s.cfg.DisableMesh,
		TunnelsEnabled: !s.cfg.DisableTunnels,
		RequireAuthKey: s.cfg.RequireAuthKey,
		Nodes:          nodes,
		Tunnels:        s.tunnels.ActiveTunnels(),
		AuthKeys:       keys,
	})
}

func (s *Server) handleCreateAuthKey(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdminAuth(w, r) {
		return
	}
	var req types.CreateAuthKeyRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	info := s.CreateAuthKey(req.Label, req.Reusable, req.ExpiresIn)
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) CreateAuthKey(label string, reusable bool, expiresIn time.Duration) types.AuthKeyInfo {
	now := time.Now()
	info := &types.AuthKeyInfo{
		Key:       generateToken("whk_"),
		Label:     label,
		Reusable:  reusable,
		CreatedAt: now,
	}
	if expiresIn > 0 {
		info.ExpiresAt = now.Add(expiresIn)
	}
	s.mu.Lock()
	s.authKeys[info.Key] = info
	_ = s.saveStateLocked()
	s.mu.Unlock()
	return *info
}

func (s *Server) checkAdminAuth(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	want := s.adminToken
	s.mu.Unlock()

	got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))
	if want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid or missing admin bearer token")
		return false
	}
	return true
}

func (s *Server) consumeAuthKeyLocked(key string, now time.Time) error {
	if key == "" {
		return errors.New("auth key required to join this wanghole network")
	}
	info, ok := s.authKeys[key]
	if !ok {
		return errors.New("invalid auth key")
	}
	if !info.ExpiresAt.IsZero() && now.After(info.ExpiresAt) {
		return errors.New("auth key expired")
	}
	if !info.Reusable && info.Used {
		return errors.New("single-use auth key already consumed")
	}
	info.Used = true
	return nil
}

func (s *Server) buildNetMapLocked(selfPub types.PublicKey) types.NetMap {
	self := *s.nodes[selfPub]
	self.Endpoints = slices.Clone(self.Endpoints)

	peers := make([]types.Peer, 0, max(0, len(s.nodes)-1))
	for pub, p := range s.nodes {
		if pub == selfPub {
			continue
		}
		cp := *p
		cp.Endpoints = slices.Clone(p.Endpoints)
		peers = append(peers, cp)
	}
	slices.SortFunc(peers, func(a, b types.Peer) int {
		return a.VIP.Compare(b.VIP)
	})

	return types.NetMap{
		Version:      s.version,
		Self:         self,
		CIDR:         s.cfg.CIDR,
		Peers:        peers,
		STUNUDPPort:  s.cfg.STUNUDPPort,
		TunnelDomain: s.cfg.TunnelDomain,
	}
}

func (s *Server) bumpLocked() {
	s.version++
	close(s.waitCh)
	s.waitCh = make(chan struct{})
}

func (s *Server) allocVIPLocked() (netip.Addr, error) {
	base4 := s.cfg.CIDR.Addr().As4()
	baseInt := binary.BigEndian.Uint32(base4[:])
	hostBits := 32 - s.cfg.CIDR.Bits()
	if hostBits < 2 {
		return netip.Addr{}, errors.New("CIDR prefix too small")
	}
	var maxHosts uint32
	if hostBits >= 31 {
		maxHosts = (1 << 30) - 2
	} else {
		maxHosts = (uint32(1) << hostBits) - 2
	}

	for range maxHosts {
		offset := s.nextHost
		s.nextHost++
		if s.nextHost > maxHosts {
			s.nextHost = 1
		}
		if offset == 0 || offset > maxHosts {
			continue
		}
		ipInt := baseInt + offset
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], ipInt)
		cand := netip.AddrFrom4(b)
		if _, taken := s.ipIndex[cand]; !taken {
			return cand, nil
		}
	}
	return netip.Addr{}, errors.New("IPAM address pool exhausted")
}

func (s *Server) allocUniqueNameLocked(raw string, pub types.PublicKey) string {
	base := sanitizeNodeName(raw)
	if base == "" {
		base = "node-" + pub.Short()[:6]
	}
	if owner, taken := s.nameIndex[base]; !taken || owner == pub {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if owner, taken := s.nameIndex[cand]; !taken || owner == pub {
			return cand
		}
	}
	return base + "-" + pub.Short()[:6]
}

func (s *Server) loadState(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var ps persistedState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return fmt.Errorf("parse server state %s: %w", path, err)
	}
	if ps.Version > 0 {
		s.version = ps.Version
	}
	s.adminToken = ps.AdminToken
	if ps.NextHost > 0 {
		s.nextHost = ps.NextHost
	}
	for _, p := range ps.Nodes {
		if p == nil {
			continue
		}
		p.Online = false
		s.nodes[p.PublicKey] = p
		s.ipIndex[p.VIP] = p.PublicKey
		s.nameIndex[p.Name] = p.PublicKey
	}
	for k, v := range ps.TunnelClients {
		s.tunnelClients[k] = v
	}
	for k, v := range ps.AuthKeys {
		if v != nil {
			s.authKeys[k] = v
		}
	}
	return nil
}

func (s *Server) saveStateLocked() error {
	if s.cfg.StatePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.StatePath), 0o700); err != nil {
		return err
	}
	nodes := make([]*types.Peer, 0, len(s.nodes))
	for _, p := range s.nodes {
		cp := *p
		nodes = append(nodes, &cp)
	}
	ps := persistedState{
		Version:       s.version,
		AdminToken:    s.adminToken,
		NextHost:      s.nextHost,
		Nodes:         nodes,
		TunnelClients: s.tunnelClients,
		AuthKeys:      s.authKeys,
	}
	raw, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.cfg.StatePath)
}

func sanitizeNodeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	var b strings.Builder
	prevHyphen := false
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevHyphen = false
		} else if (c == '-' || c == '_') && b.Len() > 0 && !prevHyphen {
			b.WriteByte('-')
			prevHyphen = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func dedupeEndpoints(in []netip.AddrPort) []netip.AddrPort {
	if len(in) == 0 {
		return nil
	}
	out := make([]netip.AddrPort, 0, len(in))
	for _, ep := range in {
		if !ep.IsValid() || ep.Port() == 0 {
			continue
		}
		addr := ep.Addr()
		if addr.Is4In6() {
			ep = netip.AddrPortFrom(addr.Unmap(), ep.Port())
		}
		if !slices.Contains(out, ep) {
			out = append(out, ep)
		}
		if len(out) >= 16 {
			break
		}
	}
	return out
}

func generateToken(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
