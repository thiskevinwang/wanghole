#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d /tmp/wh-e2e.XXXXXX)"
PORT=18480
APP_PORT=18481

cleanup() {
  "$ROOT/bin/wanghole" down --state-dir "$TMP/alpha" >/dev/null 2>&1 || true
  "$ROOT/bin/wanghole" down --state-dir "$TMP/beta" >/dev/null 2>&1 || true
  if [[ -n "${SRV_PID:-}" ]]; then kill "$SRV_PID" >/dev/null 2>&1 || true; fi
  if [[ -n "${APP_PID:-}" ]]; then kill "$APP_PID" >/dev/null 2>&1 || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT

mkdir -p "$ROOT/bin"
go build -C "$ROOT" -o bin/wanghole-server ./cmd/wanghole-server
go build -C "$ROOT" -o bin/wanghole ./cmd/wanghole

"$ROOT/bin/wanghole-server" \
  --listen "127.0.0.1:$PORT" \
  --state "$TMP/server.json" \
  --require-auth-key >"$TMP/server.log" 2>&1 &
SRV_PID=$!

for _ in {1..30}; do
  if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

KEY=$("$ROOT/bin/wanghole-server" key create \
  --server "http://127.0.0.1:$PORT" \
  --state "$TMP/server.json" \
  --reusable \
  --label e2e)
echo "Minted auth key: ${KEY:0:12}..."

"$ROOT/bin/wanghole" up \
  --server "http://127.0.0.1:$PORT" \
  --auth-key "$KEY" \
  --name alpha \
  --userspace \
  --state-dir "$TMP/alpha" >"$TMP/alpha.log" 2>&1 &

"$ROOT/bin/wanghole" up \
  --server "http://127.0.0.1:$PORT" \
  --auth-key "$KEY" \
  --name beta \
  --userspace \
  --state-dir "$TMP/beta" >"$TMP/beta.log" 2>&1 &

for _ in {1..30}; do
  if "$ROOT/bin/wanghole" status --state-dir "$TMP/alpha" 2>/dev/null | grep -q "beta"; then
    break
  fi
  sleep 0.1
done

echo ""
echo "=== Mesh Ping (alpha -> beta) ==="
"$ROOT/bin/wanghole" ping -c 3 -i 100ms --state-dir "$TMP/alpha" beta

python3 -m http.server "$APP_PORT" --bind 127.0.0.1 --directory "$TMP" >"$TMP/app.log" 2>&1 &
APP_PID=$!
echo "wanghole-tunnel-verified" >"$TMP/probe.txt"
for _ in {1..20}; do
  if curl -fsS "http://127.0.0.1:$APP_PORT/probe.txt" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

echo ""
echo "=== Attach Reverse HTTP Tunnel ==="
"$ROOT/bin/wanghole" tunnel http "$APP_PORT" \
  --subdomain liveapp \
  --detach \
  --state-dir "$TMP/alpha"

BODY=$(curl -fsS -H "Host: liveapp.localhost" "http://127.0.0.1:$PORT/probe.txt")
echo "HTTP tunnel response: $BODY"
if [[ "$BODY" != "wanghole-tunnel-verified" ]]; then
  echo "unexpected tunnel body: $BODY" >&2
  exit 1
fi

echo ""
echo "=== Client Status (alpha) ==="
"$ROOT/bin/wanghole" status --state-dir "$TMP/alpha"

echo ""
echo "=== Server Status ==="
"$ROOT/bin/wanghole-server" status \
  --server "http://127.0.0.1:$PORT" \
  --state "$TMP/server.json"
