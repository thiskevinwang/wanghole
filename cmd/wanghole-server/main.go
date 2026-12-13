package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/thiskevinwang/wanghole/internal/control"
	"github.com/thiskevinwang/wanghole/internal/types"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "key":
			runKeyCmd(os.Args[2:])
			return
		case "status":
			runStatusCmd(os.Args[2:])
			return
		}
	}
	runServe(os.Args[1:])
}

func runServe(args []string) {
	fs := flag.NewFlagSet("wanghole-server", flag.ExitOnError)
	listenAddr := fs.String("listen", ":8080", "TCP/UDP listen address for control, relay, STUN, and HTTP tunnels")
	stunAddr := fs.String("stun-addr", "", "Optional separate UDP listen address for STUN (defaults to --listen)")
	statePath := fs.String("state", "wanghole-server.json", "Path to persistent server state JSON")
	cidrStr := fs.String("cidr", "100.64.0.0/10", "IPv4 mesh CIDR pool")
	enableMesh := fs.Bool("enable-mesh", true, "Enable private mesh VPN control plane, STUN, and encrypted relay")
	enableTunnels := fs.Bool("enable-tunnels", true, "Enable public HTTP/WebSocket and TCP reverse tunnels")
	requireKey := fs.Bool("require-auth-key", false, "Require a pre-auth key (whk_...) for new nodes or tunnel clients")
	adminToken := fs.String("admin-token", os.Getenv("WANGHOLE_ADMIN_TOKEN"), "Admin API bearer token (auto-generated if empty)")
	tunnelDomain := fs.String("tunnel-domain", "", "Base wildcard domain for HTTP tunnels (e.g. tunnel.example.com)")
	publicHost := fs.String("public-host", "", "Public host[:port] advertised in tunnel URLs")
	publicProto := fs.String("public-proto", "http", "Public scheme advertised in HTTP tunnel URLs (http or https)")
	tcpBindHost := fs.String("tcp-bind-host", "0.0.0.0", "Bind address for public TCP tunnel ports")
	tlsCert := fs.String("tls-cert", "", "Optional TLS certificate file")
	tlsKey := fs.String("tls-key", "", "Optional TLS private key file")
	_ = fs.Parse(args)

	cidr, err := netip.ParsePrefix(*cidrStr)
	if err != nil {
		log.Fatalf("invalid --cidr %q: %v", *cidrStr, err)
	}
	if *tlsCert != "" && *publicProto == "http" {
		*publicProto = "https"
	}

	srv, err := control.NewServer(control.Config{
		StatePath:      *statePath,
		CIDR:           cidr,
		RequireAuthKey: *requireKey,
		DisableMesh:    !*enableMesh,
		DisableTunnels: !*enableTunnels,
		AdminToken:     *adminToken,
		TunnelDomain:   *tunnelDomain,
		PublicHost:     *publicHost,
		PublicProto:    *publicProto,
		TCPBindHost:    *tcpBindHost,
	})
	if err != nil {
		log.Fatalf("initialize server: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tcpLn, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen tcp %s: %v", *listenAddr, err)
	}
	defer tcpLn.Close()

	stunDesc := "disabled"
	if *enableMesh {
		udpBind := *stunAddr
		if udpBind == "" {
			udpBind = *listenAddr
		}
		udpConn, err := net.ListenPacket("udp4", udpBind)
		if err != nil {
			log.Fatalf("listen udp4 %s: %v", udpBind, err)
		}
		defer udpConn.Close()

		stunPort := udpConn.LocalAddr().(*net.UDPAddr).Port
		srv.SetSTUNUDPPort(stunPort)
		stunDesc = fmt.Sprintf("udp :%d", stunPort)
		go func() {
			_ = srv.ServeSTUN(ctx, udpConn)
		}()
	}

	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	mode := "zero-config auto-join"
	if *requireKey {
		mode = "auth-key required"
	}
	log.Printf("wanghole-server listening on tcp %s, stun %s (mesh=%v, tunnels=%v, %s)",
		tcpLn.Addr(), stunDesc, *enableMesh, *enableTunnels, mode)
	log.Printf("admin token: %s", srv.AdminToken())

	errCh := make(chan error, 1)
	go func() {
		if *tlsCert != "" || *tlsKey != "" {
			errCh <- httpSrv.ServeTLS(tcpLn, *tlsCert, *tlsKey)
		} else {
			errCh <- httpSrv.Serve(tcpLn)
		}
	}()

	select {
	case <-ctx.Done():
		log.Printf("shutting down wanghole-server...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}
}

func runKeyCmd(args []string) {
	if len(args) > 0 && args[0] == "create" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("wanghole-server key create", flag.ExitOnError)
	serverURL := fs.String("server", envOr("WANGHOLE_SERVER", "http://127.0.0.1:8080"), "Control server URL")
	adminToken := fs.String("admin-token", os.Getenv("WANGHOLE_ADMIN_TOKEN"), "Admin bearer token (or read from --state)")
	statePath := fs.String("state", "wanghole-server.json", "Path to server state file if --admin-token is omitted")
	label := fs.String("label", "", "Optional label for the key")
	reusable := fs.Bool("reusable", false, "Allow multiple nodes to register with this key")
	ttl := fs.Duration("ttl", 24*time.Hour, "Key expiration duration (0 for no expiry)")
	_ = fs.Parse(args)

	tok := resolveAdminToken(*adminToken, *statePath)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	info, err := control.CreateAuthKey(ctx, *serverURL, tok, types.CreateAuthKeyRequest{
		Label:     *label,
		Reusable:  *reusable,
		ExpiresIn: *ttl,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(info.Key)
}

func runStatusCmd(args []string) {
	fs := flag.NewFlagSet("wanghole-server status", flag.ExitOnError)
	serverURL := fs.String("server", envOr("WANGHOLE_SERVER", "http://127.0.0.1:8080"), "Control server URL")
	adminToken := fs.String("admin-token", os.Getenv("WANGHOLE_ADMIN_TOKEN"), "Admin bearer token")
	statePath := fs.String("state", "wanghole-server.json", "Path to server state file if --admin-token is omitted")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	_ = fs.Parse(args)

	tok := resolveAdminToken(*adminToken, *statePath)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st, err := control.FetchAdminStatus(ctx, *serverURL, tok)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return
	}
	fmt.Printf("Capabilities: mesh=%v, tunnels=%v, require-auth-key=%v (netmap v%d)\n",
		st.MeshEnabled, st.TunnelsEnabled, st.RequireAuthKey, st.Version)
	if st.MeshEnabled {
		fmt.Printf("Network CIDR: %s\n\n", st.CIDR)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "VIP\tNAME\tONLINE\tPUBLIC KEY\tENDPOINTS")
		for _, n := range st.Nodes {
			fmt.Fprintf(tw, "%s\t%s\t%v\t%s\t%v\n", n.VIP, n.Name, n.Online, n.PublicKey.Short(), n.Endpoints)
		}
		_ = tw.Flush()
	}

	if len(st.Tunnels) > 0 {
		fmt.Println("\nActive Tunnels:")
		tw2 := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw2, "ID\tMODE\tPUBLIC URL")
		for _, t := range st.Tunnels {
			fmt.Fprintf(tw2, "%s\t%s\t%s\n", t.ID, t.Mode, t.PublicURL)
		}
		_ = tw2.Flush()
	}
}

func resolveAdminToken(tok, statePath string) string {
	if tok != "" {
		return tok
	}
	if raw, err := os.ReadFile(statePath); err == nil {
		var s struct {
			AdminToken string `json:"admin_token"`
		}
		if json.Unmarshal(raw, &s) == nil && s.AdminToken != "" {
			return s.AdminToken
		}
	}
	return ""
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
