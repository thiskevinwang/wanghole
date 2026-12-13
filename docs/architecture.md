# Wanghole architecture and trust boundaries

`wanghole` combines two network paths in one Go codebase: an end-to-end encrypted peer-to-peer mesh VPN in `100.64.0.0/10` and a public reverse tunnel ingress for HTTP, WebSocket, and TCP services. Both paths share node identities and a single server port, yet they make opposite confidentiality guarantees at the server. Knowing where `wanghole-server` sees only ciphertext and where `wanghole-server` sees plaintext is the central fact of this design.

## Two data planes, two trust models

The sender encrypts every mesh VPN packet with a ChaCha20-Poly1305 session key derived from the two peers' X25519 keys. When direct UDP fails and the packet takes the `/relay` fallback through `wanghole-server`, `relay.Server` sees only the 32-byte destination `PublicKey` and an opaque ciphertext frame. Compromising `wanghole-server` during an active session does not expose VPN payloads in flight.

A reverse tunnel over `/tunnel` makes the opposite trade. External browsers and TCP clients on the public internet do not hold `wanghole` keys and do not run the `wanghole` client. `wanghole-server` terminates their incoming HTTP or TCP connections and forwards raw bytes over a `yamux` stream to the node's configured local target. `wanghole-server` sees all tunnel payloads, HTTP headers, and TCP bytes in plaintext. Anyone who can reach the server's public ingress can reach that exposed local port.

Keeping both paths in one binary pair avoids running separate coordination, STUN, DERP, and `cloudflared` daemons. At the same time, `--enable-mesh` and `--enable-tunnels` let operators turn either capability off completely so a mesh-only server never accepts public tunnel traffic and a tunnel-only server never allocates mesh VIPs, opens a UDP STUN port, or exposes peer `NetMap` state.

## System topology and trust boundaries

The system divides into four trust zones separated by five critical touch points, labeled `B1` through `B5`.

```mermaid
flowchart TB
	subgraph ZoneD["Zone D - Public Internet Callers (Untrusted, Unauthenticated)"]
		ExtHTTP["External HTTP or WebSocket Client"]
		ExtTCP["External TCP Client"]
	end

	subgraph ZoneC["Zone C - wanghole-server (Trusted for Topology and Tunnel Plaintext, Untrusted for VPN Plaintext)"]
		Ingress["HTTP Subdomain Router and TCP Listeners"]
		Ctrl["control.Server - IPAM, Auth Keys, NetMap Watch, UDP STUN"]
		TunSrv["tunnel.Server - yamux Stream Multiplexer"]
		RelaySrv["relay.Server - Opaque Frame Router"]
		SrvState["wanghole-server.json - 0600 State and Admin Token"]
	end

	subgraph ZoneB["Zone B - Underlay Network (Untrusted LAN, NAT, WAN)"]
		UDPNet["Direct Peer UDP Path - Spoofable, Observable"]
		CtrlNet["TCP and UDP Port 8080 Path"]
	end

	subgraph ZoneA1["Zone A - Client Host Alpha (Trusted Local Privilege Domain)"]
		CLI["wanghole CLI"]
		IPC["daemon IPC Server - wanghole.sock 0600"]
		TUN["tun.Device - utun, /dev/net/tun, or MemTUN"]
		NodeA["daemon.Node - Cryptokey Source IP Filter"]
		MagicA["magicsock.Conn and crypto.Engine"]
		TunCli["tunnel.RunClient - Local Forwarder"]
		LocalApp["Local App on 127.0.0.1"]
		IdA["identity.json - 0600 X25519 and Ed25519 Private Keys"]
	end

	subgraph ZoneA2["Zone A - Client Host Beta (Peer Privilege Domain)"]
		MagicB["Peer magicsock.Conn and crypto.Engine"]
		TUNB["Peer tun.Device"]
	end

	CLI -->|"B1: Unix Socket UID Check"| IPC
	IPC --> NodeA
	IPC --> TunCli
	IdA --> MagicA
	IdA --> TunCli

	TUN <-->|"B2: CIDR Filter and Cryptokey Source IP Check"| NodeA
	NodeA <--> MagicA

	MagicA <-->|"B3: 4-DH AEAD + Replay Window + Ed25519 Disco"| UDPNet
	UDPNet <--> MagicB
	MagicB <--> TUNB

	MagicA <-->|"B4: Ed25519 SignedAuth + Opaque AEAD Relay"| CtrlNet
	TunCli <-->|"B4: Ed25519 SignedAuth + yamux Stream"| CtrlNet
	CtrlNet <--> Ctrl
	CtrlNet <--> RelaySrv
	CtrlNet <--> TunSrv
	RelaySrv <-->|"Opaque AEAD Frames"| MagicB
	Ctrl --> SrvState

	ExtHTTP -->|"B5: Unauthenticated Public Ingress"| Ingress
	ExtTCP -->|"B5: Unauthenticated Public Ingress"| Ingress
	Ingress --> TunSrv
	TunCli -->|"Dial Fixed LocalTarget Only"| LocalApp
```

For terminal readers without Mermaid rendering, the four zones and five touch points map onto host and network boundaries as follows:

```text
+-----------------------------------------------------------------------------+
| ZONE D: PUBLIC CALLERS (Untrusted, no wanghole client)                      |
|   Browser / Webhook / TCP client                                            |
+--------------------------------------+--------------------------------------+
                                       |
                      [B5] Public Tunnel Ingress Boundary
                      Host header, /_tunnel/<sub>/, or public TCP port.
                      No caller auth. X-Wanghole-Control isolated.
                                       |
                                       v
+-----------------------------------------------------------------------------+
| ZONE C: WANGHOLE-SERVER (Single TCP + UDP port, e.g. :8080)                 |
|                                                                             |
|  +-----------------------+  +--------------------+  +--------------------+  |
|  | control.Server        |  | tunnel.Server      |  | relay.Server       |  |
|  | Pins PubKey<->SignKey |  | Terminates HTTP,   |  | Routes [dstPub][ct]|  |
|  | IPAM 100.64.0.0/10    |  | opens yamux stream |  | Sees NO VPN        |  |
|  | NetMap watch + STUN   |  | Sees PLAINTEXT     |  | plaintext          |  |
|  +-----------+-----------+  +---------+----------+  +---------+----------+  |
+--------------|------------------------|-----------------------|-------------+
               |                        |                       |
      [B4] Authenticated Control, Tunnel Upgrade, and Relay Boundary
      Ed25519 SignedAuth (+/-5m skew, purpose-bound) + optional whk_ auth key
               |                        |                       |
+--------------|------------------------|-----------------------|-------------+
| ZONE B: UNTRUSTED UNDERLAY NETWORK (LAN, NAT, Public Internet)              |
+--------------|------------------------|-----------------------|-------------+
               |                        |                       |
               |                        |              +--------+--------+
               v                        v              | Peer Host Beta  |
+---------------------------------------------------+  | magicsock.Conn  |
| ZONE A: CLIENT HOST ALPHA                         |  +--------+--------+
|                                                   |           ^
|  +-------------------+   +---------------------+  |           |
|  | magicsock.Conn    |<->| tunnel.RunClient    |  |   [B3] Direct Peer UDP
|  | crypto.Engine     |   | Dials ONLY fixed    |  |   Noise-style 4-DH AEAD,
|  +---------+---------+   | 127.0.0.1:port      |  |   64-pkt replay window,
|            ^             +----------+----------+  |   Ed25519 Disco sigs
|            |                        |             |           |
|   [B2] Cryptokey Routing            v             |           |
|   srcIP == vipByPub[peer]    +--------------+     |           |
|            |                 | Local Target |     |           |
|            v                 +--------------+     |           |
|  +-------------------+                            |           |
|  | OS utun / tun0    |   +---------------------+  |           |
|  +-------------------+   | wanghole.sock 0600  |  |           |
|                          +----------+----------+  |           |
|                                     ^             |           |
|                            [B1] Local Unix IPC    |           |
|                            Same-UID CLI callers   |           |
+-------------------------+-------------------------+           |
                          |                                     |
                          +-------------------------------------+
```

## Critical touch points in detail

Every security check in `wanghole` sits at one of the five touch points shown above. Internal functions behind these gates operate on validated `types.PublicKey`, `netip.Addr`, and `*crypto.Session` values.

### B1: Local daemon IPC (`wanghole.sock`)

`daemon.Node.startIPC` in [daemon.go](../internal/daemon/daemon.go) binds a Unix domain socket inside the node state directory and sets mode `0600`. On macOS, `sockaddr_un.sun_path` accepts at most 104 bytes. When a deep state directory path exceeds 100 bytes, `DefaultSocketPath` hashes the directory path into `/tmp/wanghole-<hash>.sock` and still sets mode `0600`.

Any local process running under the daemon's UID can call `POST /v1/tunnels` to expose a local port or `POST /v1/shutdown` to stop the node. When you run `sudo wanghole up` for kernel TUN access, `DefaultStateDir` places the state directory at `/var/lib/wanghole` owned by `root`. That ownership restricts `wanghole status`, `wanghole tunnel --detach`, and `wanghole down` to `root`.

### B2: Kernel L3 TUN and cryptokey routing

`tun.Device` in [tun.go](../internal/tun/tun.go) reads and writes raw IP packets at MTU `1380`. On macOS, `darwinTUN` in [tun_darwin.go](../internal/tun/tun_darwin.go) strips and prepends the 4-byte BSD protocol family header on `AF_SYSTEM` `utun` sockets. On Linux, `linuxTUN` in [tun_linux.go](../internal/tun/tun_linux.go) opens `/dev/net/tun` with `IFF_TUN | IFF_NO_PI`.

Two checks guard the boundary between `tun.Device` and `magicsock.Conn` in [daemon.go](../internal/daemon/daemon.go):

- Outbound packets read in `tunReadLoop` must be IPv4 packets whose destination lies within `NetMap.CIDR` and does not equal `Self.VIP`. Non-mesh traffic routed to the interface by mistake is dropped before encryption.
- Inbound packets decrypted from a peer in `handleInboundIP` must pass strict cryptokey routing: `srcIP == vipByPub[srcPeer]` and `dstIP == selfVIP`. Even if peer `100.64.0.2` is compromised, `daemon.Node` drops any packet from that peer claiming source IP `100.64.0.3` before writing to the kernel TUN device.

### B3: Direct peer-to-peer UDP (`magicsock` and `crypto.Engine`)

`magicsock.Conn` in [magicsock.go](../internal/magicsock/magicsock.go) binds an unprivileged UDPv4 socket that receives datagrams from any host on the network. Because UDP source addresses are easy to spoof, `magicsock` never updates a peer's `directAddr` on unauthenticated bytes:

- **Handshake authentication.** `TypeHandshakeInit` is `125` bytes on the wire and encrypts the initiator's 32-byte `PublicKey`, 4-byte `SenderIndex`, 8-byte nanosecond timestamp, and 32-byte `StaticProof` HMAC under `X25519(esk_A, pk_B)`. `crypto.Engine.HandleHandshakeInit` in [crypto.go](../internal/crypto/crypto.go) decrypts the payload, rejects unknown peers via `isAuthorizedPeer`, and checks `StaticProof` with `X25519(sk_B, pk_A)`. The engine also enforces a 5-minute clock window and requires `lastInitNano` timestamps per peer to increase strictly so captured handshakes cannot replay. `TypeHandshakeResp` is `61` bytes, smaller than `TypeHandshakeInit`, which prevents UDP reflection amplification.
- **Authenticated roaming.** `TypeData` carries a 4-byte `ReceiverIndex`, an 8-byte packet counter, and ChaCha20-Poly1305 ciphertext. `handleDataPacket` updates `ps.directAddr` to the packet's UDP `srcAddr` only after `sess.Open` verifies both the Poly1305 tag and the 64-packet `ReplayWindow`. An off-path attacker sending forged `TypeData` datagrams cannot redirect a peer's roaming endpoint.
- **Signed NAT probes.** `TypeDiscoPing` and `TypeDiscoPong` carry a 64-byte Ed25519 signature verified against the sender's `SigningKey` from `NetMap` via `verifyPeerSig`. Unsigned or forged NAT traversal probes are discarded before `noteDirectRx` runs.

### B4: Server control, relay, and tunnel upgrade (`TCP :8080` and `UDP :8080`)

`control.Server` in [server.go](../internal/control/server.go) multiplexes control endpoints, `/relay` upgrades, `/tunnel` upgrades, and HTTP tunnel ingress on one TCP listener, alongside `ServeSTUN` on one UDP socket.

Every node-to-server request attaches `types.SignedAuth`, an Ed25519 signature over `"wanghole-auth-v1:<pub>:<signPub>:<timestamp>:<purpose>"`:

- **Key pinning on first registration.** When an unknown `PublicKey` calls `POST /api/v1/register`, `control.Server` permanently binds `PublicKey` to `SigningKey` in memory and in `wanghole-server.json`. If `--require-auth-key` is active, registration first consumes a valid `whk_` key from `consumeAuthKeyLocked`. Later calls with the same `PublicKey` and a different `SigningKey` fail with `403 Forbidden`.
- **Purpose and replay window binding.** `crypto.VerifySignedAuth` checks `|now - timestamp| <= 5m` and matches `Purpose` against `"register"`, `"endpoints"`, `"watch"`, `"relay"`, or `"tunnel"`. A captured `"watch"` header cannot authenticate a `GET /tunnel` or `GET /relay` upgrade.
- **Relay isolation.** On `relay.Server` in [relay.go](../internal/relay/relay.go), each upgraded client owns a bounded 256-frame `sendCh`. When a sender transmits `frameSendPacket`, `relay.Server` stamps the authenticated sender's `PublicKey` onto `frameRecvPacket`, and `magicsock.Conn.handleDataPacket` verifies `sess.Peer == relaySender`. One registered peer cannot spoof relayed frames from another peer. If a receiver stalls, its 256-frame buffer drops excess frames without blocking other peers.
- **Admin bearer token.** `GET /api/v1/admin/status` and `POST /api/v1/admin/keys` compare `Authorization: Bearer wha_...` against `s.adminToken` using `subtle.ConstantTimeCompare`.
- **Transport TLS in production.** Without `--tls-cert` and `--tls-key` or a TLS proxy in front of `wanghole-server`, control JSON and `/tunnel` streams cross Zone B in cleartext TCP. Within the 5-minute skew window, an active network attacker on plain HTTP could also replay a captured `SignedAuth` header. Mesh VPN `TypeData` packets remain encrypted end-to-end in either case, but internet-facing deployments should run `wanghole-server` behind TLS.

### B5: Public tunnel ingress (`tunnel.Server` to `tunnel.RunClient`)

`control.Server.ServeHTTP` separates public tunnel requests from control traffic before dispatching to `http.ServeMux`:

1. Requests starting with `/_tunnel/<subdomain>/` strip that prefix and route straight to `tunnel.Server.ServeIngress`.
2. Requests without `X-Wanghole-Control`, `Upgrade: wanghole-relay/1`, or `Upgrade: wanghole-tunnel/1` check `tunnel.Server.MatchSubdomain(r.Host)`. Because `control.Client` sets `X-Wanghole-Control: 1` on every API call, an active HTTP tunnel subdomain cannot shadow `/api/v1/*` on the same port.

Inside [tunnel.go](../internal/tunnel/tunnel.go), `serveHTTPTunnel` rejects registration when another `PublicKey` already holds the requested subdomain (`existing.owner != owner`). Reconnects from the same `PublicKey` replace its own previous session cleanly. On the client, `handleLocalForward` dials only the static `localTarget` configured by the local user. Remote visitors control the HTTP path or TCP bytes sent to that target, never the target host or port itself.

## Key runtime flows

### Peer session setup and NAT hole punching

When Node Alpha sends its first packet to Node Beta, `magicsock.Conn` avoids a startup stall. It buffers up to `32` packets in `peerState.queue`, runs the 4-DH handshake over the connected relay immediately, and punches a direct UDP path in parallel.

```mermaid
sequenceDiagram
	participant TUNA as Alpha tun.Device
	participant MagicA as Alpha magicsock.Conn
	participant Relay as wanghole-server /relay
	participant MagicB as Beta magicsock.Conn
	participant TUNB as Beta tun.Device

	TUNA->>MagicA: IPv4 packet (100.64.0.1 to 100.64.0.2)
	Note over MagicA: Queue packet in ps.queue (max 32)
	par Immediate encrypted handshake via Relay
		MagicA->>Relay: frameSendPacket [BetaPub, HandshakeInit]
		Relay->>MagicB: frameRecvPacket [AlphaPub, HandshakeInit]
		MagicB->>Relay: frameSendPacket [AlphaPub, HandshakeResp]
		Relay->>MagicA: frameRecvPacket [BetaPub, HandshakeResp]
		Note over MagicA: Derive AEAD keys and flush ps.queue
		MagicA->>Relay: frameSendPacket [BetaPub, TypeData(IPv4)]
		Relay->>MagicB: frameRecvPacket [AlphaPub, TypeData(IPv4)]
		MagicB->>TUNB: Verify srcIP == 100.64.0.1, write to TUN
	and Parallel UDP hole punch
		MagicA->>MagicB: UDP DiscoPing to Beta endpoints (Ed25519 signed)
		MagicA->>Relay: frameSendPacket [BetaPub, CallMeMaybe(Alpha endpoints)]
		Relay->>MagicB: frameRecvPacket [AlphaPub, CallMeMaybe]
		MagicB->>MagicA: UDP DiscoPing to Alpha endpoints (opens Beta NAT)
		MagicB->>MagicA: UDP DiscoPong (Ed25519 signed)
		Note over MagicA: Set ps.directAddr (TTL 35s), record RTT
	end
	TUNA->>MagicA: Subsequent IPv4 packets
	MagicA->>MagicB: Direct UDP TypeData (bypasses server)
	MagicB->>TUNB: Decrypt, verify replay and srcIP, write to TUN
```

Two details in this flow prevent common mesh VPN failure modes:

- **Simultaneous handshake glare.** If Alpha and Beta send their first packets at the same millisecond, both transmit `HandshakeInit`. `crypto.Engine` tracks outbound `pendingByIdx` separately from active sessions and retains both `currentByPub` and `prevByPub` indexed by 4-byte `LocalIndex` in `byIndex`. Both handshakes complete, and `SessionByIndex` decrypts packets under either session index without drops.
- **Automatic relay fallback.** `peerState.activeDirect` expires a direct UDP path if no authenticated direct packet arrives within `35` seconds (`directPathTTL`). The next packet automatically sends through `relay.Client` and triggers a new `probePeer` burst (`1.5` second cooldown) to restore direct UDP after a Wi-Fi or NAT change.

### Public HTTP and TCP reverse tunnels

Reverse tunnels invert the TCP connection direction so nodes behind NAT or strict inbound firewalls serve public traffic without router port forwarding.

```mermaid
sequenceDiagram
	participant Caller as External Caller (Zone D)
	participant Srv as wanghole-server :8080 (Zone C)
	participant Cli as wanghole tunnel Client (Zone A)
	participant App as Local Service 127.0.0.1:3000

	Cli->>Srv: GET /tunnel (Upgrade: wanghole-tunnel/1, SignedAuth purpose=tunnel, optional X-Wanghole-Auth-Key)
	Srv-->>Cli: 101 Switching Protocols
	Cli->>Srv: 4B len + JSON TunnelRegistration (mode, subdomain or port)
	Srv-->>Cli: 4B len + JSON TunnelRegistrationAck (public_url)
	Note over Cli,Srv: Establish yamux session (20s keepalive)

	Caller->>Srv: HTTP Request (Host: myapp.localhost) or TCP Connect
	Srv->>Cli: yamux.Open() new stream
	Cli->>App: net.DialTimeout("tcp", "127.0.0.1:3000", 3s)
	Caller->>Srv: Request body, WebSocket frames, or TCP half-close FIN
	Srv->>Cli: Stream over yamux (raw HTTP or halfCloseConn TCP frames)
	Cli->>App: Proxy bytes and propagate CloseWrite()
	App-->>Cli: Response bytes
	Cli-->>Srv: Stream over yamux
	Srv-->>Caller: Response bytes
```

In `hashicorp/yamux`, `Stream.Close()` closes both directions at once and causes pending reads to return `io.EOF`. HTTP/1.1 requests and WebSocket upgrades frame their own boundaries and run directly over raw `yamux.Stream` connections through Go's `httputil.ReverseProxy`. Raw TCP tools such as `echo hello | nc host port` rely on TCP half-close (`SHUT_WR`), closing their write side before reading the server's reply. To preserve half-close semantics, `tunnel.go` wraps TCP tunnel streams in `halfCloseConn`. Data writes emit `[0x01][len][data]` chunks, and `CloseWrite()` emits a `[0x02][0x0000]` FIN frame while leaving the reverse `yamux` direction open for the reply.

## Residual risks and current design limits

This architecture trades feature breadth for a small, auditable codebase. Operators deploying `wanghole` should plan around five current limits:

1. **No mesh ACL rules yet.** Every node authorized in `NetMap` can reach every other node's `100.64.x.y` VIP on all ports. Workload isolation currently requires separate `wanghole-server` instances.
2. **Open join unless `--require-auth-key` is set.** In default zero-config mode, any client that can reach `POST /api/v1/register` can register a new `PublicKey` and join the mesh. Internet-facing servers must enable `--require-auth-key` and distribute `whk_` tokens out of band.
3. **Single-node JSON state file.** `control.Server` writes state atomically via temporary file rename to `wanghole-server.json`. That persistence model fits one coordination server up to hundreds of peers, not multi-region active-active clusters.
4. **IPv4-only overlay and underlay sockets.** Mesh VIPs allocate from `100.64.0.0/10` IPv4, and `magicsock` binds `udp4`. `ParseIPv4Addrs` drops IPv6 packets written to an OS `utun` device.
5. **No built-in ACME client yet.** `wanghole-server` accepts `--tls-cert` and `--tls-key` for native HTTPS, or sits behind Caddy or Nginx for wildcard TLS termination on `--tunnel-domain`.

For exact byte offsets, packet tags, and HTTP schemas, see the [protocol and API reference](./protocol-reference.md).
