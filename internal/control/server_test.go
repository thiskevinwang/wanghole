package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thiskevinwang/wanghole/internal/crypto"
	"github.com/thiskevinwang/wanghole/internal/relay"
	"github.com/thiskevinwang/wanghole/internal/tunnel"
	"github.com/thiskevinwang/wanghole/internal/types"
	"github.com/thiskevinwang/wanghole/internal/wire"
)

func TestControlRelaySTUNAndTunnels(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	statePath := filepath.Join(t.TempDir(), "server.json")
	srv, err := NewServer(Config{
		StatePath:   statePath,
		TCPBindHost: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Start UDP STUN socket.
	stunConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stunConn.Close()
	stunPort := stunConn.LocalAddr().(*net.UDPAddr).Port
	srv.SetSTUNUDPPort(stunPort)
	go srv.ServeSTUN(ctx, stunConn)

	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Register two nodes (sticky IPAM + deduplicated names).
	idA, _ := crypto.GenerateIdentity()
	idB, _ := crypto.GenerateIdentity()
	clientA := NewClient(ts.URL, idA)
	clientB := NewClient(ts.URL, idB)

	nmA, err := clientA.Register(ctx, "laptop", "", nil)
	if err != nil {
		t.Fatalf("Register A: %v", err)
	}
	if nmA.Self.VIP.String() != "100.64.0.1" {
		t.Fatalf("got VIP %s, want 100.64.0.1", nmA.Self.VIP)
	}

	// Watch NetMap on A while B joins.
	watchCh := make(chan types.NetMap, 1)
	go func() {
		nm, err := clientA.WatchNetMap(ctx, nmA.Version)
		if err == nil {
			watchCh <- nm
		}
	}()

	time.Sleep(40 * time.Millisecond)
	nmB, err := clientB.Register(ctx, "laptop", "", nil)
	if err != nil {
		t.Fatalf("Register B: %v", err)
	}
	if nmB.Self.VIP.String() != "100.64.0.2" || nmB.Self.Name != "laptop-2" {
		t.Fatalf("unexpected B registration: %+v", nmB.Self)
	}

	select {
	case updated := <-watchCh:
		if len(updated.Peers) != 1 || updated.Peers[0].PublicKey != idB.PublicKey {
			t.Fatalf("unexpected watched peers: %+v", updated.Peers)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for NetMap watch push")
	}

	// Re-registering A returns the exact same VIP.
	nmA2, err := clientA.Register(ctx, "laptop", "", nil)
	if err != nil || nmA2.Self.VIP != nmA.Self.VIP {
		t.Fatalf("sticky VIP failed: %v %+v", err, nmA2.Self)
	}

	// 2. Test STUN reflexive UDP discovery.
	probeSock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probeSock.Close()
	tx := wire.TxID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	if _, err := probeSock.WriteTo(wire.EncodeSTUNReq(tx), stunConn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var sbuf [128]byte
	_ = probeSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	sn, _, err := probeSock.ReadFrom(sbuf[:])
	if err != nil {
		t.Fatalf("STUN read: %v", err)
	}
	gotTx, observed, err := wire.DecodeSTUNResp(sbuf[:sn])
	if err != nil || gotTx != tx {
		t.Fatalf("DecodeSTUNResp: %v", err)
	}
	wantPort := uint16(probeSock.LocalAddr().(*net.UDPAddr).Port)
	if observed.Port() != wantPort {
		t.Fatalf("STUN observed port %d, want %d", observed.Port(), wantPort)
	}

	// 3. Test DERP-style Relay between A and B.
	recvB := make(chan []byte, 1)
	rcA := relay.NewClient(ts.URL, idA, nil)
	rcB := relay.NewClient(ts.URL, idB, func(src types.PublicKey, pkt []byte) {
		if src == idA.PublicKey {
			recvB <- pkt
		}
	})
	go rcA.Run(ctx)
	go rcB.Run(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for (!rcA.Online() || !rcB.Online()) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !rcA.Online() || !rcB.Online() {
		t.Fatal("relay clients failed to connect")
	}

	if err := rcA.Send(idB.PublicKey, []byte("encrypted-frame-xyz")); err != nil {
		t.Fatalf("relay send: %v", err)
	}
	select {
	case got := <-recvB:
		if string(got) != "encrypted-frame-xyz" {
			t.Fatalf("relay payload mismatch: %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for relayed frame")
	}

	// 4. Test Built-in HTTP Tunnel (including HTTP + raw Upgrade streaming!).
	localApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj := w.(http.Hijacker)
			c, _, _ := hj.Hijack()
			defer c.Close()
			_, _ = c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nws-ready\n"))
			line, _ := bufio.NewReader(c).ReadString('\n')
			_, _ = c.Write([]byte("echo:" + line))
			return
		}
		w.Header().Set("X-Tunnel-Path", r.URL.Path)
		_, _ = w.Write([]byte("hello from private app"))
	}))
	defer localApp.Close()

	httpReady := make(chan types.ActiveTunnel, 1)
	go tunnel.RunClient(ctx, tunnel.ClientOptions{
		ServerURL:   ts.URL,
		Identity:    idA,
		Mode:        types.TunnelHTTP,
		Subdomain:   "demo",
		LocalTarget: localApp.Listener.Addr().String(),
		OnReady: func(info types.ActiveTunnel) {
			httpReady <- info
		},
	})

	var httpTun types.ActiveTunnel
	select {
	case httpTun = <-httpReady:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP tunnel failed to become ready")
	}
	if httpTun.Subdomain != "demo" {
		t.Fatalf("unexpected subdomain %q", httpTun.Subdomain)
	}

	// Request via Host: demo.localhost
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/dashboard", nil)
	req.Host = "demo.localhost"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello from private app" || resp.Header.Get("X-Tunnel-Path") != "/dashboard" {
		t.Fatalf("HTTP tunnel Host routing failed: code=%d body=%q path=%q", resp.StatusCode, body, resp.Header.Get("X-Tunnel-Path"))
	}

	// Request via WebSocket upgrade through the HTTP tunnel!
	rawConn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_, _ = rawConn.Write([]byte("GET /ws HTTP/1.1\r\nHost: demo.localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
	wsReader := bufio.NewReader(rawConn)
	wsResp, err := http.ReadResponse(wsReader, nil)
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("WebSocket upgrade through tunnel failed: %v %+v", err, wsResp)
	}
	banner, _ := wsReader.ReadString('\n')
	if strings.TrimSpace(banner) != "ws-ready" {
		t.Fatalf("unexpected ws banner %q", banner)
	}
	_, _ = rawConn.Write([]byte("ping-over-ws\n"))
	echoed, _ := wsReader.ReadString('\n')
	if strings.TrimSpace(echoed) != "echo:ping-over-ws" {
		t.Fatalf("unexpected ws echo %q", echoed)
	}

	// 5. Test Built-in TCP Tunnel!
	tcpBackend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpBackend.Close()
	go func() {
		for {
			c, err := tcpBackend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				_, _ = conn.Write(bytes.ToUpper(data))
			}(c)
		}
	}()

	tcpReady := make(chan types.ActiveTunnel, 1)
	go tunnel.RunClient(ctx, tunnel.ClientOptions{
		ServerURL:   ts.URL,
		Identity:    idB,
		Mode:        types.TunnelTCP,
		RemotePort:  0,
		LocalTarget: tcpBackend.Addr().String(),
		OnReady: func(info types.ActiveTunnel) {
			tcpReady <- info
		},
	})

	var tcpTun types.ActiveTunnel
	select {
	case tcpTun = <-tcpReady:
	case <-time.After(3 * time.Second):
		t.Fatal("TCP tunnel failed to become ready")
	}

	pubTCP, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strings.Split(tcpTun.PublicURL, ":")[2]), 2*time.Second)
	if err != nil {
		t.Fatalf("dial public TCP tunnel: %v", err)
	}
	_, _ = pubTCP.Write([]byte("hello tcp tunnel"))
	_ = pubTCP.(*net.TCPConn).CloseWrite()
	tcpOut, err := io.ReadAll(pubTCP)
	_ = pubTCP.Close()
	if err != nil || string(tcpOut) != "HELLO TCP TUNNEL" {
		t.Fatalf("TCP tunnel roundtrip failed: %v %q", err, tcpOut)
	}
}

func TestAuthKeyEnforcement(t *testing.T) {
	ctx := context.Background()
	srv, err := NewServer(Config{RequireAuthKey: true})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	id1, _ := crypto.GenerateIdentity()
	c1 := NewClient(ts.URL, id1)
	if _, err := c1.Register(ctx, "n1", "", nil); err == nil {
		t.Fatal("expected unauthenticated registration to fail")
	}

	keyInfo, err := CreateAuthKey(ctx, ts.URL, srv.AdminToken(), types.CreateAuthKeyRequest{
		Label:    "one-shot",
		Reusable: false,
	})
	if err != nil {
		t.Fatalf("CreateAuthKey: %v", err)
	}
	if _, err := c1.Register(ctx, "n1", keyInfo.Key, nil); err != nil {
		t.Fatalf("Register with valid auth key: %v", err)
	}

	// Second distinct node cannot reuse a single-use key.
	id2, _ := crypto.GenerateIdentity()
	c2 := NewClient(ts.URL, id2)
	if _, err := c2.Register(ctx, "n2", keyInfo.Key, nil); err == nil {
		t.Fatal("expected single-use key reuse to fail")
	}
}

func TestSeparateCapabilitiesAndTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Both disabled must fail construction.
	if _, err := NewServer(Config{DisableMesh: true, DisableTunnels: true}); err == nil {
		t.Fatal("expected NewServer with both capabilities disabled to fail")
	}

	// 1. Tunnel-only HTTPS server (mesh disabled, auth key required).
	tunOnlySrv, err := NewServer(Config{
		DisableMesh:    true,
		RequireAuthKey: true,
		PublicProto:    "https",
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsTunTS := httptest.NewTLSServer(tunOnlySrv)
	defer tlsTunTS.Close()

	tlsHTTPClient := tlsTunTS.Client()
	tlsCfg := &tls.Config{InsecureSkipVerify: true}

	idA, _ := crypto.GenerateIdentity()
	ctrlA := &Client{serverURL: tlsTunTS.URL, id: idA, http: tlsHTTPClient}

	// Mint single-use auth key over TLS admin endpoint.
	adminClient := &Client{serverURL: tlsTunTS.URL, http: tlsHTTPClient}
	var keyInfo types.AuthKeyInfo
	if err := adminClient.doJSON(ctx, http.MethodPost, "/api/v1/admin/keys",
		types.CreateAuthKeyRequest{Label: "tun-only", Reusable: false},
		map[string]string{"Authorization": "Bearer " + tunOnlySrv.AdminToken()},
		&keyInfo,
	); err != nil {
		t.Fatalf("mint key on TLS tunnel-only server: %v", err)
	}

	// Mesh registration must be rejected even with a valid auth key.
	if _, err := ctrlA.Register(ctx, "alpha", keyInfo.Key, nil); err == nil {
		t.Fatal("expected mesh Register to fail when DisableMesh is true")
	}

	// Standalone HTTPS tunnel client must succeed using the auth key directly, without mesh VIP allocation.
	localApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https-tunnel-only-ok"))
	}))
	defer localApp.Close()

	readyCh := make(chan types.ActiveTunnel, 1)
	tunCtx, tunCancel := context.WithCancel(ctx)
	go tunnel.RunClient(tunCtx, tunnel.ClientOptions{
		ServerURL:   tlsTunTS.URL,
		Identity:    idA,
		AuthKey:     keyInfo.Key,
		TLSConfig:   tlsCfg,
		Mode:        types.TunnelHTTP,
		Subdomain:   "secureapp",
		LocalTarget: localApp.Listener.Addr().String(),
		OnReady:     func(info types.ActiveTunnel) { readyCh <- info },
	})

	select {
	case info := <-readyCh:
		if !strings.HasPrefix(info.PublicURL, "https://secureapp.") {
			t.Fatalf("expected https public URL, got %q", info.PublicURL)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HTTPS tunnel-only client failed to connect")
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, tlsTunTS.URL+"/", nil)
	req.Host = "secureapp.localhost"
	resp, err := tlsHTTPClient.Do(req)
	if err != nil {
		t.Fatalf("HTTPS ingress request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "https-tunnel-only-ok" {
		t.Fatalf("unexpected HTTPS tunnel body %q", body)
	}

	var st AdminStatusResponse
	if err := adminClient.doJSON(ctx, http.MethodGet, "/api/v1/admin/status", nil,
		map[string]string{"Authorization": "Bearer " + tunOnlySrv.AdminToken()}, &st); err != nil {
		t.Fatal(err)
	}
	if st.MeshEnabled || !st.TunnelsEnabled || len(st.Nodes) != 0 {
		t.Fatalf("unexpected tunnel-only admin status: %+v", st)
	}
	tunCancel()

	// 2. Mesh-only HTTPS server (tunnels disabled).
	meshOnlySrv, err := NewServer(Config{
		DisableTunnels: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsMeshTS := httptest.NewTLSServer(meshOnlySrv)
	defer tlsMeshTS.Close()

	meshHTTP := tlsMeshTS.Client()
	idB, _ := crypto.GenerateIdentity()
	ctrlMeshA := &Client{serverURL: tlsMeshTS.URL, id: idA, http: meshHTTP}
	ctrlMeshB := &Client{serverURL: tlsMeshTS.URL, id: idB, http: meshHTTP}

	if _, err := ctrlMeshA.Register(ctx, "a", "", nil); err != nil {
		t.Fatalf("mesh-only Register A over TLS: %v", err)
	}
	if _, err := ctrlMeshB.Register(ctx, "b", "", nil); err != nil {
		t.Fatalf("mesh-only Register B over TLS: %v", err)
	}

	// Relay upgrade over TLS must work on mesh-only server.
	recvCh := make(chan []byte, 1)
	rcA := relay.NewClient(tlsMeshTS.URL, idA, nil)
	rcA.SetTLSConfig(tlsCfg)
	rcB := relay.NewClient(tlsMeshTS.URL, idB, func(src types.PublicKey, pkt []byte) {
		recvCh <- pkt
	})
	rcB.SetTLSConfig(tlsCfg)
	go rcA.Run(ctx)
	go rcB.Run(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for (!rcA.Online() || !rcB.Online()) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if err := rcA.Send(idB.PublicKey, []byte("tls-relay-frame")); err != nil {
		t.Fatalf("TLS relay send: %v", err)
	}
	select {
	case got := <-recvCh:
		if string(got) != "tls-relay-frame" {
			t.Fatalf("TLS relay frame mismatch %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TLS relay frame")
	}

	// Tunnel upgrade must fail immediately on mesh-only server.
	err = tunnel.RunClient(ctx, tunnel.ClientOptions{
		ServerURL:   tlsMeshTS.URL,
		Identity:    idA,
		TLSConfig:   tlsCfg,
		Mode:        types.TunnelHTTP,
		Subdomain:   "blocked",
		LocalTarget: localApp.Listener.Addr().String(),
	})
	if err == nil {
		t.Fatal("expected tunnel upgrade to fail when DisableTunnels is true")
	}
}
