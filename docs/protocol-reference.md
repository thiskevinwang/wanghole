# Wanghole protocol and API reference

This document specifies the cryptographic parameters, binary wire formats, HTTP endpoints, Unix IPC endpoints, and persisted state files implemented in `github.com/thiskevinwang/wanghole`. For design rationale and trust boundaries, see [Wanghole architecture and trust boundaries](./architecture.md).

## Cryptographic parameters

Defined in [crypto.go](../internal/crypto/crypto.go) and [types.go](../internal/types/types.go):

| Parameter | Algorithm or value | Size or limit |
| --- | --- | --- |
| Node key agreement | X25519 (`crypto/ecdh`) | 32-byte private key, 32-byte public key, 64 hex chars |
| Node request and disco signing | Ed25519 (`crypto/ed25519`) | 64-byte private key, 32-byte public key, 64-byte signature |
| Key derivation | HKDF-SHA256 (`crypto/hkdf`) | 32-byte derived AEAD keys |
| Static proof MAC | HMAC-SHA256 (`crypto/hmac`) | 32-byte tag |
| Transport and handshake AEAD | ChaCha20-Poly1305 | 32-byte key, 12-byte nonce, 16-byte tag |
| `MaxAuthSkew` | Signed timestamp tolerance | `5m0s` |
| `RekeyAfterTime` | Proactive session rekey age | `3m0s` |
| `SessionExpireTime` | Hard session expiration age | `6m0s` |
| `ReplayWindow` | Sliding anti-replay bitmap | 64 packets (`uint64`) |

### `SignedAuth` canonical message

`Identity.SignAuth` signs the UTF-8 byte string:

```text
wanghole-auth-v1:<public_key_hex>:<signing_key_hex>:<unix_seconds>:<purpose>
```

Valid `purpose` strings are `"register"`, `"endpoints"`, `"watch"`, `"relay"`, and `"tunnel"`.

### Handshake key schedule

Given initiator static keypair `(sk_A, pk_A)`, initiator ephemeral keypair `(esk_A, eph_A)`, initiator index `idx_A` (`uint32` little-endian), responder static keypair `(sk_B, pk_B)`, responder ephemeral keypair `(esk_B, eph_B)`, and responder index `idx_B` (`uint32` little-endian):

1. Shared secrets:
   - `ss_ss = X25519(sk_A, pk_B) = X25519(sk_B, pk_A)`
   - `ss_es = X25519(esk_A, pk_B) = X25519(sk_B, eph_A)`
   - `ss_se = X25519(sk_A, eph_B) = X25519(esk_B, pk_A)`
   - `ss_ee = X25519(esk_A, eph_B) = X25519(esk_B, eph_A)`
2. `HandshakeInit` key and proof:
   - `initKey = HKDF-SHA256(ikm=ss_es, salt="wanghole-v1-salt", info="wanghole-v1-init" || eph_A || pk_B, len=32)`
   - `initAAD = "wanghole-v1-ik" || eph_A || pk_B`
   - `staticProof = HMAC-SHA256(key=ss_ss, data="wanghole-v1-init-static" || eph_A || pk_B || idx_A || ts_nano_LE64)`
3. Master and transport keys:
   - `master = HKDF-SHA256(ikm=ss_ss || ss_es || ss_se || ss_ee, salt="wanghole-v1-session-salt", info="wanghole-v1-session" || eph_A || eph_B || idx_A, len=32)`
   - `respKey = HKDF-SHA256(ikm=master, salt=nil, info="resp-aead", len=32)`
   - `respAAD = "wanghole-v1-resp" || eph_A || eph_B`
   - `initToResp = HKDF-SHA256(ikm=master, salt=idx_A || idx_B, info="transport-i2r", len=32)`
   - `respToInit = HKDF-SHA256(ikm=master, salt=idx_A || idx_B, info="transport-r2i", len=32)`
4. Transport AEAD (`Session.Seal` and `Session.Open`):
   - `counter` starts at `1` (`atomic.Uint64.Add(1)`).
   - Nonce (12 bytes): 4 zero bytes followed by `counter` (`uint64` little-endian).
   - AAD (12 bytes): `receiver_index` (`uint32` little-endian) followed by `counter` (`uint64` little-endian).

## Binary wire packets (`internal/wire`)

Defined in [wire.go](../internal/wire/wire.go). All multi-byte integers inside `internal/wire` and `internal/crypto` use little-endian byte order.

| Type byte | Constant | Total bytes | Layout |
| --- | --- | --- | --- |
| `0x01` | `TypeHandshakeInit` | `125` | `type(1) \|\| eph_A(32) \|\| AEAD(pk_A(32) \|\| idx_A(4) \|\| ts_nano(8) \|\| static_proof(32))` |
| `0x02` | `TypeHandshakeResp` | `61` | `type(1) \|\| idx_A(4) \|\| eph_B(32) \|\| AEAD(idx_A(4) \|\| idx_B(4))` |
| `0x03` | `TypeData` | `29 + len(inner)` | `type(1) \|\| receiver_idx(4) \|\| counter(8) \|\| AEAD(inner)` |
| `0x04` | `TypeDiscoPing` | `149` | `type(1) \|\| tx_id(12) \|\| sender_pub(32) \|\| target_pub(32) \|\| ts_nano(8) \|\| ed25519_sig(64)` |
| `0x05` | `TypeDiscoPong` | `142 + addr_len` | `type(1) \|\| tx_id(12) \|\| sender_pub(32) \|\| target_pub(32) \|\| addr_len(1) \|\| addr(N) \|\| ed25519_sig(64)` |
| `0x06` | `TypeCallMeMaybe` | variable | `type(1) \|\| sender_pub(32) \|\| ts_nano(8) \|\| count(1) \|\| [addr_len(1) \|\| addr]... \|\| ed25519_sig(64)`, max 32 addrs |
| `0x07` | `TypeSTUNReq` | `21` | `type(1) \|\| "WHSTUN01"(8) \|\| tx_id(12)` |
| `0x08` | `TypeSTUNResp` | `21 + len(addr)` | `type(1) \|\| "WHSTUN01"(8) \|\| tx_id(12) \|\| observed_addr` |

`addr` bytes use Go's `netip.AddrPort.MarshalBinary()` format, which is `6` bytes for IPv4.

### Encrypted `TypeData` inner payload tags

Every `inner` plaintext passed to `Session.Seal` begins with a 1-byte tag:

| Inner tag | Constant | Payload layout |
| --- | --- | --- |
| `0x01` | `InnerIPPacket` | Raw IPv4 packet (`DefaultMTU = 1380` bytes) |
| `0x02` | `InnerKeepalive` | Empty (`0` bytes) |
| `0x03` | `InnerEchoReq` | `seq(4, LE) \|\| sent_unix_nano(8, LE)` |
| `0x04` | `InnerEchoResp` | `seq(4, LE) \|\| sent_unix_nano(8, LE)` |

## Stream framing (`internal/relay` and `internal/tunnel`)

Multi-byte frame lengths on TCP upgrade streams use big-endian byte order.

### Relay stream (`Upgrade: wanghole-relay/1`)

Defined in [relay.go](../internal/relay/relay.go). Each frame begins with `frame_type(1) || payload_len(2, BE)`, up to `maxFramePayload = 65535`:

| Frame type | Constant | Direction | Payload |
| --- | --- | --- | --- |
| `0x01` | `frameSendPacket` | Client to Server | `dst_pub(32) \|\| wire_packet` |
| `0x02` | `frameRecvPacket` | Server to Client | `src_pub(32) \|\| wire_packet` |
| `0x03` | `framePing` | Client to Server | Keepalive echo bytes (`"ka"` every `25s`) |
| `0x04` | `framePong` | Server to Client | Echoed `framePing` payload |

Read timeout on both sides is `90s`. Write timeout is `10s`. Per-client server send queue depth is `256` frames.

### Tunnel stream (`Upgrade: wanghole-tunnel/1`)

Defined in [tunnel.go](../internal/tunnel/tunnel.go):

1. After `101 Switching Protocols`, the client writes `json_len(4, BE) || TunnelRegistration JSON` (`1 <= json_len <= 1048576`).
2. The server responds with `json_len(4, BE) || TunnelRegistrationAck JSON`.
3. When `ack.ok == true`, the server starts `yamux.Server` and the client starts `yamux.Client` with `KeepAliveInterval = 20s`.
4. For each inbound visitor connection, the server opens a new `yamux` stream:
   - When `mode == "http"`, raw HTTP/1.1 bytes and `101 Switching Protocols` upgrades travel directly over the `yamux` stream.
   - When `mode == "tcp"`, `halfCloseConn` wraps the stream in `tag(1) || chunk_len(2, BE) || chunk` frames up to `32768` bytes per write. `tag = 0x01` (`hcData`) carries data and `tag = 0x02` (`hcFIN`, length `0`) signals TCP `CloseWrite()`.

## Control and ingress HTTP API (`wanghole-server`)

Defined in [server.go](../internal/control/server.go). Control clients send `X-Wanghole-Control: 1` on all control requests so active HTTP tunnel subdomains never intercept control routes.

| Method and path | Auth | Request body or query | Response |
| --- | --- | --- | --- |
| `GET /healthz` | None | None | `200` `{"ok": true}` |
| `POST /api/v1/register` | `body.auth` (`purpose="register"`), plus `auth_key` if `--require-auth-key` | `types.RegisterRequest` (max 64 KiB) | `200` `types.RegisterResponse` |
| `POST /api/v1/endpoints` | `body.auth` (`purpose="endpoints"`) | `types.EndpointUpdateRequest` (max 64 KiB) | `200` `{"version": <uint64>}` |
| `GET /api/v1/netmap/watch` | `X-Wanghole-Auth` header (`purpose="watch"`) | Query `after=<uint64>`, long-polls up to `25s` | `200` `types.NetMap` |
| `GET /relay` | `X-Wanghole-Auth` header (`purpose="relay"`), `Upgrade: wanghole-relay/1` | None | `101 Switching Protocols` |
| `GET /tunnel` | `X-Wanghole-Auth` header (`purpose="tunnel"`), optional `X-Wanghole-Auth-Key`, `Upgrade: wanghole-tunnel/1` | Post-upgrade `TunnelRegistration` frame | `101 Switching Protocols`, or `403` when `--enable-tunnels=false` |
| `GET /api/v1/admin/status` | `Authorization: Bearer wha_...` | None | `200` `control.AdminStatusResponse` |
| `POST /api/v1/admin/keys` | `Authorization: Bearer wha_...` | `types.CreateAuthKeyRequest` (max 16 KiB) | `201` `types.AuthKeyInfo` |
| `ANY /_tunnel/<subdomain>/*` | None, public ingress | Strips `/_tunnel/<subdomain>` prefix | Proxied upstream response, `404`, or `502` |
| `ANY /*` with matching `Host` | None, public ingress | Skipped when `X-Wanghole-Control` is set | Proxied upstream response or `502` |

## Local daemon Unix IPC API (`wanghole.sock`)

Defined in [daemon.go](../internal/daemon/daemon.go). Bound as an HTTP/1.1 server on `<state-dir>/wanghole.sock`, or `/tmp/wanghole-<sha256[:6]>.sock` when the path exceeds 100 bytes, with mode `0600`.

| Method and path | Request JSON | Response |
| --- | --- | --- |
| `GET /v1/status` | None | `200` `types.DaemonStatus` |
| `POST /v1/ping` | `{"target": "<name-or-vip>"}` | `200` `types.PingResult` (`504` on 3s timeout) |
| `POST /v1/tunnels` | `{"mode": "http"\|"tcp", "local_target": "...", "subdomain": "...", "remote_port": 0}` | `201` `types.ActiveTunnel` |
| `DELETE /v1/tunnels/<id-or-sub>` | None | `200` `{"stopped": "..."}` or `404` |
| `POST /v1/shutdown` | None | `200` `{"stopping": true}` |

## Persisted files and networking constants

| File or constant | Default location or value | Permissions and notes |
| --- | --- | --- |
| Client state dir | `/var/lib/wanghole` (UID 0), `~/.wanghole` (non-root), or `$WANGHOLE_STATE_DIR` | Directory mode `0700` |
| Client identity | `<state-dir>/identity.json` | Mode `0600`, atomic `.tmp` rename |
| Server state | `./wanghole-server.json` (`--state`) | Mode `0600`, atomic `.tmp` rename, clears `online` flags on reload |
| `DefaultCIDR` | `100.64.0.0/10` (`--cidr`) | Sticky IPv4 IPAM per `PublicKey` |
| `DefaultMTU` | `1380` | Leaves headroom for 30-byte `TypeData`, UDP, and IPv4 headers |
| `directPathTTL` | `35s` | Direct UDP inactivity threshold before relay fallback |
| `discoProbeCooldown` | `1500ms` | Minimum interval between non-forced disco bursts per peer |
| `maxQueuedPackets` | `32` | Per-peer packet buffer while initial handshake completes |
