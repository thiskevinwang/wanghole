# wanghole

Minimal zero-config mesh VPN and reverse tunnel system in Go.

## Build

Build both the server and client binaries:

```sh
go build -o bin/wanghole-server ./cmd/wanghole-server
go build -o bin/wanghole ./cmd/wanghole
```

## Quick start

### 1. Start the server

Run `wanghole-server` on a single port. TCP `:8080` serves the control API, the encrypted peer relay, and HTTP tunnel ingress. UDP `:8080` answers STUN reflexive address probes.

```sh
./bin/wanghole-server --listen :8080
```

To require pre-auth keys before new nodes can join, pass `--require-auth-key` and mint a key:

```sh
./bin/wanghole-server --listen :8080 --require-auth-key
./bin/wanghole-server key create --reusable --label dev
```

### 2. Connect machines to the mesh VPN

To create a real kernel TUN interface (`utun` on macOS, `/dev/net/tun` on Linux), run `wanghole up` as root:

```sh
sudo ./bin/wanghole up --server http://127.0.0.1:8080 --name laptop
```

To run without `sudo` for local testing, mesh pings, or tunnels, pass `--userspace`:

```sh
./bin/wanghole up --server http://127.0.0.1:8080 --name devbox --userspace --state-dir /tmp/wh-devbox
```

Check peer paths and send encrypted mesh pings:

```sh
./bin/wanghole status
./bin/wanghole ping devbox
```

### 3. Expose local services through public tunnels

To expose a local HTTP or WebSocket service in the foreground without running `wanghole up`, run `wanghole tunnel http`:

```sh
./bin/wanghole tunnel http 3000 --server http://127.0.0.1:8080 --subdomain myapp
# Public URL: http://myapp.localhost:8080
```

To expose a raw local TCP port such as SSH or Postgres, run `wanghole tunnel tcp`:

```sh
./bin/wanghole tunnel tcp 22 --server http://127.0.0.1:8080
```

To attach a tunnel in the background to an already-running local `wanghole up` daemon, pass `--detach`:

```sh
./bin/wanghole tunnel http 3000 --subdomain myapp --detach
./bin/wanghole status
./bin/wanghole tunnel stop myapp
```

## Documentation

- [Architecture and trust boundaries](./docs/architecture.md) explains the four trust zones, the five security touch points, NAT hole-punching, and why mesh relay traffic stays zero-knowledge while reverse tunnels terminate in plaintext.
- [Protocol and API reference](./docs/protocol-reference.md) specifies the X25519 and Ed25519 key schedules, binary wire packet layouts, HTTP control routes, and Unix IPC endpoints.
- [Deployment examples](./examples/README.md) provides Terraform configurations starting with a low-cost AWS EC2 `t4g.nano` setup in [examples/aws-ec2](./examples/aws-ec2/README.md).
