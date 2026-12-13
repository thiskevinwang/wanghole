package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/thiskevinwang/wanghole/internal/crypto"
	"github.com/thiskevinwang/wanghole/internal/daemon"
	"github.com/thiskevinwang/wanghole/internal/tunnel"
	"github.com/thiskevinwang/wanghole/internal/types"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "up":
		cmdUp(os.Args[2:])
	case "down":
		cmdDown(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "ping":
		cmdPing(os.Args[2:])
	case "tunnel":
		cmdTunnel(os.Args[2:])
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `wanghole - minimal zero-config mesh VPN & reverse tunnels

Usage:
  wanghole up [flags]                         Connect this machine to the mesh VPN
  wanghole down [flags]                       Disconnect the running local daemon
  wanghole status [--json]                    Show mesh IP, peer paths, and active tunnels
  wanghole ping [-c N] <peer-name-or-ip>      Send encrypted mesh pings to a peer
  wanghole tunnel http <port|addr> [flags]    Expose a local HTTP/WebSocket service publicly
  wanghole tunnel tcp <port|addr> [flags]     Expose a local TCP port publicly
  wanghole tunnel stop <id|subdomain>         Stop an active daemon-attached tunnel
`)
}

func cmdUp(args []string) {
	fs := flag.NewFlagSet("wanghole up", flag.ExitOnError)
	serverURL := fs.String("server", envOr("WANGHOLE_SERVER", "http://127.0.0.1:8080"), "Coordination server URL")
	authKey := fs.String("auth-key", os.Getenv("WANGHOLE_AUTH_KEY"), "Optional pre-auth key (whk_...)")
	name := fs.String("name", "", "Node hostname on the mesh (defaults to system hostname)")
	stateDir := fs.String("state-dir", daemon.DefaultStateDir(), "State directory for node identity and socket")
	iface := fs.String("tun", "", "Preferred TUN interface name (e.g. utun8 or wanghole0)")
	userspace := fs.Bool("userspace", false, "Run with rootless in-memory userspace TUN (no sudo required)")
	udpPort := fs.Int("udp-port", 0, "Local UDP port for direct peer traffic (0 = automatic)")
	var initTunnels multiFlag
	fs.Var(&initTunnels, "tunnel", "Expose tunnel on startup: http:<localPort>[:subdomain] or tcp:<localPort>[:remotePort]")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	node, err := daemon.Start(ctx, daemon.Config{
		ServerURL:     *serverURL,
		AuthKey:       *authKey,
		Name:          *name,
		StateDir:      *stateDir,
		InterfaceName: *iface,
		Userspace:     *userspace,
		UDPPort:       *udpPort,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer node.Close()

	for _, spec := range initTunnels {
		info, err := startParsedTunnel(ctx, node, spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "tunnel %q error: %v\n", spec, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "[wanghole] tunnel active: %s -> %s\n", info.PublicURL, info.LocalTarget)
	}

	select {
	case <-ctx.Done():
	case <-node.Done():
	}
}

func startParsedTunnel(ctx context.Context, node *daemon.Node, spec string) (types.ActiveTunnel, error) {
	parts := strings.Split(spec, ":")
	if len(parts) < 2 {
		return types.ActiveTunnel{}, fmt.Errorf("expected http:<port>[:subdomain] or tcp:<port>[:remotePort]")
	}
	mode := types.TunnelMode(strings.ToLower(parts[0]))
	localPort := parts[1]
	switch mode {
	case types.TunnelHTTP:
		sub := ""
		if len(parts) >= 3 {
			sub = parts[2]
		}
		return node.StartTunnel(ctx, types.TunnelHTTP, localPort, sub, 0)
	case types.TunnelTCP:
		rport := 0
		if len(parts) >= 3 {
			fmt.Sscanf(parts[2], "%d", &rport)
		}
		return node.StartTunnel(ctx, types.TunnelTCP, localPort, "", rport)
	default:
		return types.ActiveTunnel{}, fmt.Errorf("unsupported tunnel mode %q", mode)
	}
}

func cmdDown(args []string) {
	fs := flag.NewFlagSet("wanghole down", flag.ExitOnError)
	stateDir := fs.String("state-dir", daemon.DefaultStateDir(), "State directory")
	_ = fs.Parse(args)

	ipc := daemon.NewIPCClient(daemon.DefaultSocketPath(*stateDir))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ipc.Shutdown(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("wanghole stopped")
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("wanghole status", flag.ExitOnError)
	stateDir := fs.String("state-dir", daemon.DefaultStateDir(), "State directory")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	ipc := daemon.NewIPCClient(daemon.DefaultSocketPath(*stateDir))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st, err := ipc.Status(ctx)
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

	relayState := "offline"
	if st.RelayOnline {
		relayState = "connected"
	}
	fmt.Printf("%s  %s  (%s, relay %s", st.Self.VIP, st.Self.Name, st.Interface, relayState)
	if st.PublicUDP != "" {
		fmt.Printf(", udp %s", st.PublicUDP)
	}
	fmt.Printf(")\n")

	if len(st.Peers) == 0 {
		fmt.Println("\nNo other peers registered yet.")
	} else {
		fmt.Println()
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "VIP\tNAME\tONLINE\tPATH\tRTT\tRX / TX")
		for _, p := range st.Peers {
			path := p.Path
			if p.Path == "direct" && p.DirectAddr != "" {
				path = "direct " + p.DirectAddr
			}
			rtt := "-"
			if p.RTTMillis > 0 {
				rtt = fmt.Sprintf("%.2fms", p.RTTMillis)
			}
			fmt.Fprintf(tw, "%s\t%s\t%v\t%s\t%s\t%s / %s\n",
				p.VIP, p.Name, p.Online, path, rtt, formatBytes(p.RxBytes), formatBytes(p.TxBytes))
		}
		_ = tw.Flush()
	}

	if len(st.Tunnels) > 0 {
		fmt.Println("\nTunnels:")
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tMODE\tPUBLIC URL\tLOCAL TARGET")
		for _, t := range st.Tunnels {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.ID, t.Mode, t.PublicURL, t.LocalTarget)
		}
		_ = tw.Flush()
	}
}

func cmdPing(args []string) {
	fs := flag.NewFlagSet("wanghole ping", flag.ExitOnError)
	stateDir := fs.String("state-dir", daemon.DefaultStateDir(), "State directory")
	count := fs.Int("c", 4, "Number of pings to send")
	interval := fs.Duration("i", 500*time.Millisecond, "Interval between pings")
	_ = fs.Parse(reorderFlagsFirst(args, map[string]bool{"-state-dir": true, "--state-dir": true, "-c": true, "--c": true, "-i": true, "--i": true}))

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: wanghole ping [-c 4] <peer-name-or-ip>")
		os.Exit(1)
	}
	target := fs.Arg(0)
	ipc := daemon.NewIPCClient(daemon.DefaultSocketPath(*stateDir))

	success := 0
	for i := range *count {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		res, err := ipc.Ping(ctx, target)
		cancel()
		if err != nil {
			fmt.Printf("ping %s: %v\n", target, err)
		} else {
			success++
			via := res.Path
			if res.Endpoint != "" {
				via = fmt.Sprintf("%s (%s)", res.Path, res.Endpoint)
			}
			fmt.Printf("pong from %s (%s) via %s in %.2fms\n", res.PeerName, res.PeerVIP, via, res.RTTMillis)
		}
		if i+1 < *count {
			time.Sleep(*interval)
		}
	}
	if success == 0 {
		os.Exit(1)
	}
}

func cmdTunnel(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: wanghole tunnel <http|tcp|stop> ...")
		os.Exit(1)
	}
	sub := args[0]
	switch sub {
	case "http":
		runTunnelStart(types.TunnelHTTP, args[1:])
	case "tcp":
		runTunnelStart(types.TunnelTCP, args[1:])
	case "stop":
		fs := flag.NewFlagSet("wanghole tunnel stop", flag.ExitOnError)
		stateDir := fs.String("state-dir", daemon.DefaultStateDir(), "State directory")
		_ = fs.Parse(reorderFlagsFirst(args[1:], map[string]bool{"-state-dir": true, "--state-dir": true}))
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "usage: wanghole tunnel stop <id-or-subdomain>")
			os.Exit(1)
		}
		ipc := daemon.NewIPCClient(daemon.DefaultSocketPath(*stateDir))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := ipc.StopTunnel(ctx, fs.Arg(0)); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("stopped tunnel %s\n", fs.Arg(0))
	default:
		fmt.Fprintf(os.Stderr, "unknown tunnel subcommand %q (expected http, tcp, or stop)\n", sub)
		os.Exit(1)
	}
}

func runTunnelStart(mode types.TunnelMode, args []string) {
	fs := flag.NewFlagSet("wanghole tunnel "+string(mode), flag.ExitOnError)
	serverURL := fs.String("server", envOr("WANGHOLE_SERVER", "http://127.0.0.1:8080"), "Server URL (used in foreground standalone mode)")
	authKey := fs.String("auth-key", os.Getenv("WANGHOLE_AUTH_KEY"), "Optional auth key if node is not registered yet")
	stateDir := fs.String("state-dir", daemon.DefaultStateDir(), "State directory")
	subdomain := fs.String("subdomain", "", "Requested HTTP subdomain (auto-generated if empty)")
	remotePort := fs.Int("remote-port", 0, "Requested public TCP port on server (0 = automatic)")
	detach := fs.Bool("detach", false, "Attach tunnel to the running local `wanghole up` daemon instead of blocking")

	takesVal := map[string]bool{
		"-server": true, "--server": true,
		"-auth-key": true, "--auth-key": true,
		"-state-dir": true, "--state-dir": true,
		"-subdomain": true, "--subdomain": true,
		"-remote-port": true, "--remote-port": true,
	}
	_ = fs.Parse(reorderFlagsFirst(args, takesVal))

	if fs.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "usage: wanghole tunnel %s <local-port-or-host:port> [flags]\n", mode)
		os.Exit(1)
	}
	localTarget := tunnel.NormalizeLocalTarget(fs.Arg(0))

	if *detach {
		ipc := daemon.NewIPCClient(daemon.DefaultSocketPath(*stateDir))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		info, err := ipc.StartTunnel(ctx, mode, localTarget, *subdomain, *remotePort)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("%s -> %s (id: %s)\n", info.PublicURL, info.LocalTarget, info.ID)
		return
	}

	// Standalone foreground mode (works like `cloudflared tunnel --url ...`, no sudo or running daemon required).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	idPath := filepath.Join(*stateDir, "identity.json")
	id, err := crypto.LoadOrCreateIdentity(idPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load identity: %v\n", err)
		os.Exit(1)
	}

	err = tunnel.RunClient(ctx, tunnel.ClientOptions{
		ServerURL:   *serverURL,
		Identity:    id,
		AuthKey:     *authKey,
		Mode:        mode,
		Subdomain:   *subdomain,
		RemotePort:  *remotePort,
		LocalTarget: localTarget,
		OnReady: func(info types.ActiveTunnel) {
			fmt.Printf("Tunnel ready: %s -> %s\n", info.PublicURL, info.LocalTarget)
		},
	})
	if err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "tunnel error: %v\n", err)
		os.Exit(1)
	}
}

// reorderFlagsFirst allows positional args before flags (e.g. `wanghole tunnel http 3000 --subdomain app`).
func reorderFlagsFirst(args []string, takesValue map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && takesValue[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func formatBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1fGiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1fMiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fKiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
