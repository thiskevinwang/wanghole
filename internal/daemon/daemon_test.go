package daemon

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/thiskevinwang/wanghole/internal/control"
	"github.com/thiskevinwang/wanghole/internal/tun"
	"github.com/thiskevinwang/wanghole/internal/types"
)

func TestEndToEndMeshDirectRelayAndTunnels(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tmp := t.TempDir()
	srv, err := control.NewServer(control.Config{
		StatePath:   filepath.Join(tmp, "server.json"),
		TCPBindHost: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}

	stunConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stunConn.Close()
	srv.SetSTUNUDPPort(stunConn.LocalAddr().(*net.UDPAddr).Port)
	go srv.ServeSTUN(ctx, stunConn)

	ts := httptest.NewServer(srv)
	defer ts.Close()

	quietLog := log.New(io.Discard, "", 0)

	// Start Alice (UDP enabled) and Bob (UDP enabled).
	aliceDir := filepath.Join(tmp, "alice")
	aliceSock := DefaultSocketPath(aliceDir)
	alice, err := Start(ctx, Config{
		ServerURL:  ts.URL,
		Name:       "alice",
		StateDir:   aliceDir,
		SocketPath: aliceSock,
		Userspace:  true,
		Logger:     quietLog,
	})
	if err != nil {
		t.Fatalf("start alice: %v", err)
	}
	defer alice.Close()

	bobDir := filepath.Join(tmp, "bob")
	bob, err := Start(ctx, Config{
		ServerURL:  ts.URL,
		Name:       "bob",
		StateDir:   bobDir,
		SocketPath: DefaultSocketPath(bobDir),
		Userspace:  true,
		Logger:     quietLog,
	})
	if err != nil {
		t.Fatalf("start bob: %v", err)
	}
	defer bob.Close()

	// Start Charlie behind simulated UDP-blocking CGNAT (relay-only fallback).
	charlieDir := filepath.Join(tmp, "charlie")
	charlie, err := Start(ctx, Config{
		ServerURL:        ts.URL,
		Name:             "charlie",
		StateDir:         charlieDir,
		SocketPath:       DefaultSocketPath(charlieDir),
		Userspace:        true,
		DisableDirectUDP: true,
		Logger:           quietLog,
	})
	if err != nil {
		t.Fatalf("start charlie: %v", err)
	}
	defer charlie.Close()

	// Wait until all nodes see 2 peers and relay connections are online.
	waitForCondition(t, 4*time.Second, func() bool {
		stA := alice.Status()
		stB := bob.Status()
		stC := charlie.Status()
		return stA.RelayOnline && stB.RelayOnline && stC.RelayOnline &&
			len(stA.Peers) == 2 && len(stB.Peers) == 2 && len(stC.Peers) == 2
	})

	// 1. Ping Bob from Alice via IPCClient: verify upgrade to direct UDP path!
	ipcA := NewIPCClient(aliceSock)
	var directRes types.PingResult
	for range 5 {
		res, err := ipcA.Ping(ctx, "bob")
		if err != nil {
			t.Fatalf("ping bob: %v", err)
		}
		directRes = res
		if res.Path == "direct" {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if directRes.Path != "direct" {
		t.Fatalf("expected direct UDP path between alice and bob, got %+v", directRes)
	}

	// 2. Send real L3 IPv4 ICMP Echo Request across the encrypted mesh TUN (100.64.0.1 -> 100.64.0.2).
	aliceVIP := alice.Status().Self.VIP
	bobVIP := bob.Status().Self.VIP
	charlieVIP := charlie.Status().Self.VIP

	payload := []byte("wanghole-l3-packet-payload")
	icmpReq := tun.BuildICMPEchoRequest(aliceVIP, bobVIP, 0x1234, 1, payload)
	if err := alice.MemTUN().InjectOutbound(icmpReq); err != nil {
		t.Fatal(err)
	}

	// Verify Bob receives the raw IPv4 packet AND Alice receives Bob's ICMP Echo Reply!
	inBob, err := bob.MemTUN().ReadInbound(ctx)
	if err != nil {
		t.Fatalf("bob ReadInbound: %v", err)
	}
	if !bytes.Equal(inBob, icmpReq) {
		t.Fatalf("bob inbound packet mismatch")
	}

	replyAtAlice, err := alice.MemTUN().ReadInbound(ctx)
	if err != nil {
		t.Fatalf("alice ReadInbound reply: %v", err)
	}
	rSrc, rDst, ok := tun.ParseIPv4Addrs(replyAtAlice)
	if !ok || rSrc != bobVIP || rDst != aliceVIP || replyAtAlice[20] != 0 {
		t.Fatalf("unexpected ICMP Echo Reply header: ok=%v src=%s dst=%s type=%d", ok, rSrc, rDst, replyAtAlice[20])
	}

	// 3. Anti-spoofing check: forged source IP (100.64.0.99) from Alice must be dropped by Bob.
	spoofReq := tun.BuildICMPEchoRequest(netip.MustParseAddr("100.64.0.99"), bobVIP, 0x9999, 1, []byte("spoof"))
	_ = alice.MemTUN().InjectOutbound(spoofReq)
	shortCtx, shortCancel := context.WithTimeout(ctx, 120*time.Millisecond)
	if _, err := bob.MemTUN().ReadInbound(shortCtx); err == nil {
		t.Fatal("expected spoofed source IP packet to be dropped by cryptokey routing")
	}
	shortCancel()

	// 4. Relay fallback check: Alice <-> Charlie (UDP blocked on Charlie).
	relayRes, err := ipcA.Ping(ctx, "charlie")
	if err != nil {
		t.Fatalf("ping charlie over relay: %v", err)
	}
	if relayRes.Path != "relay" {
		t.Fatalf("expected relay path to UDP-blocked charlie, got %+v", relayRes)
	}

	icmpToCharlie := tun.BuildICMPEchoRequest(aliceVIP, charlieVIP, 0x2222, 2, []byte("via-encrypted-relay"))
	if err := alice.MemTUN().InjectOutbound(icmpToCharlie); err != nil {
		t.Fatal(err)
	}
	replyFromCharlie, err := alice.MemTUN().ReadInbound(ctx)
	if err != nil {
		t.Fatalf("alice ReadInbound from charlie: %v", err)
	}
	cSrc, cDst, _ := tun.ParseIPv4Addrs(replyFromCharlie)
	if cSrc != charlieVIP || cDst != aliceVIP {
		t.Fatalf("unexpected reply from charlie: %s -> %s", cSrc, cDst)
	}

	// 5. Daemon-attached HTTP tunnel via IPCClient.
	localWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("served-by-alice:" + r.URL.Path))
	}))
	defer localWeb.Close()

	tunInfo, err := ipcA.StartTunnel(ctx, types.TunnelHTTP, localWeb.Listener.Addr().String(), "aliceapp", 0)
	if err != nil {
		t.Fatalf("ipc StartTunnel: %v", err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/hello", nil)
	req.Host = "aliceapp.localhost"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "served-by-alice:/hello" {
		t.Fatalf("unexpected tunnel response %q", body)
	}

	if err := ipcA.StopTunnel(ctx, tunInfo.ID); err != nil {
		t.Fatalf("StopTunnel: %v", err)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out waiting for condition")
}
