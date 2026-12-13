#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <ec2-public-ip-or-host> [ssh-key-path]" >&2
  exit 1
fi

HOST="$1"
KEY_ARGS=()
if [[ $# -ge 2 ]]; then
  KEY_ARGS=("-i" "$2")
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$(mktemp /tmp/wanghole-server-arm64.XXXXXX)"
trap 'rm -f "$OUT"' EXIT

echo "Cross-compiling linux/arm64 wanghole-server..."
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -C "$ROOT" -ldflags="-s -w" -o "$OUT" ./cmd/wanghole-server

echo "Uploading binary to ec2-user@$HOST..."
scp "${KEY_ARGS[@]}" "$OUT" "ec2-user@$HOST:/tmp/wanghole-server.new"
ssh "${KEY_ARGS[@]}" "ec2-user@$HOST" \
  "sudo install -m 0755 /tmp/wanghole-server.new /usr/local/bin/wanghole-server && rm -f /tmp/wanghole-server.new && sudo systemctl restart wanghole-server && sudo systemctl status --no-pager wanghole-server"
