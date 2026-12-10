#!/usr/bin/env bash
# Interop test: runnet (SS client) <-> sing-box (SS server, independent Go implementation).
#
# Usage: SING_BOX=/path/to/sing-box scripts/interop/ss-singbox.sh
#   RUNNET defaults to target/release/runnet (build with `cargo build --release`).
# Requires: python3, curl. Works on Linux and macOS.
set -euo pipefail

SING_BOX=${SING_BOX:-sing-box}
RUNNET=${RUNNET:-target/release/runnet}
WORK=$(mktemp -d)
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT

command -v "$SING_BOX" >/dev/null || { echo "sing-box not found (set SING_BOX)"; exit 2; }
[ -x "$RUNNET" ] || { echo "runnet binary not found at $RUNNET (cargo build --release)"; exit 2; }
"$SING_BOX" version | head -1

free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
wait_port() { for _ in $(seq 50); do (echo >/dev/tcp/127.0.0.1/"$1") 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened"; return 1; }

# Target: static HTTP server with a random 16 MiB file.
mkdir -p "$WORK/www"
head -c $((16 * 1024 * 1024)) /dev/urandom > "$WORK/www/blob"
WWW_PORT=$(free_port)
(cd "$WORK/www" && exec python3 -m http.server "$WWW_PORT" --bind 127.0.0.1 >/dev/null 2>&1) &
PIDS+=($!)
wait_port "$WWW_PORT"

METHODS=(
  "2022-blake3-aes-128-gcm|$(head -c 16 /dev/urandom | base64)"
  "2022-blake3-aes-256-gcm|$(head -c 32 /dev/urandom | base64)"
  "2022-blake3-chacha20-poly1305|$(head -c 32 /dev/urandom | base64)"
  "aes-128-gcm|interop-password"
  "aes-256-gcm|interop-password"
  "chacha20-ietf-poly1305|interop-password"
)

fail=0
for entry in "${METHODS[@]}"; do
  method=${entry%%|*}; password=${entry#*|}
  SS_PORT=$(free_port); MIXED_PORT=$(free_port)

  cat > "$WORK/sb.json" <<JSON
{ "log": { "level": "warn" },
  "inbounds": [ { "type": "shadowsocks", "listen": "127.0.0.1", "listen_port": $SS_PORT,
                  "method": "$method", "password": "$password" } ],
  "outbounds": [ { "type": "direct" } ] }
JSON
  cat > "$WORK/runnet.yaml" <<YAML
version: 1
general: { log-level: warn, mixed: { port: $MIXED_PORT } }
nodes:
  - { name: sb, type: ss, server: 127.0.0.1, port: $SS_PORT, method: $method, password: "$password" }
rules: [ "FINAL,sb" ]
YAML

  "$SING_BOX" run -c "$WORK/sb.json" & SB_PID=$!
  "$RUNNET" run -c "$WORK/runnet.yaml" & RUNNET_PID=$!
  wait_port "$SS_PORT"; wait_port "$MIXED_PORT"

  for proxy in "socks5h://127.0.0.1:$MIXED_PORT" "http://127.0.0.1:$MIXED_PORT"; do
    rm -f "$WORK/got"
    start=$(python3 -c 'import time;print(time.time())')
    if curl -sf --noproxy '' --max-time 60 -x "$proxy" "http://127.0.0.1:$WWW_PORT/blob" -o "$WORK/got" \
       && cmp -s "$WORK/got" "$WORK/www/blob"; then
      secs=$(python3 -c "import time;print(f'{time.time()-$start:.2f}')")
      echo "PASS  $method  ${proxy%%:*}  16MiB in ${secs}s"
    else
      echo "FAIL  $method  ${proxy%%:*}"; fail=1
    fi
  done
  if python3 "$(dirname "$0")/socks5_udp_check.py" "$MIXED_PORT" >/dev/null; then
    echo "PASS  $method  udp"
  else
    echo "FAIL  $method  udp"; fail=1
  fi
  kill "$SB_PID" "$RUNNET_PID" 2>/dev/null || true; wait "$SB_PID" "$RUNNET_PID" 2>/dev/null || true
done

exit $fail
