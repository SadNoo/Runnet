#!/usr/bin/env bash
# End-to-end test of the built-in Tailscale node against a local Headscale
# (open-source coordination server, BSD-3-Clause; test only, never shipped)
# and a second tsnet device that echoes TCP / UDP and serves HTTP.
#
#   scripts/tailscale-e2e.sh
#
# Covers: auth-key sign-in, TCP and UDP by tailnet IP (v4 + v6) and MagicDNS
# name through the mixed inbound, TAILNET routing in direct mode, automatic
# sign-in from the saved login after a restart, browser sign-in (approved
# with the Headscale CLI), logout. Needs Go and Python 3.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
HEADSCALE_VERSION=v0.29.8
work=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  if [ "${KEEP:-}" = 1 ]; then echo "logs kept in $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*"
  for f in "$work"/*.log; do echo "--- $f"; tail -40 "$f"; done
  exit 1
}
# Plain HTTP to the test DERP server (Headscale's embedded one, no TLS).
export TS_DEBUG_USE_DERP_HTTP=1
# Never send test traffic through a host proxy.
unset no_proxy NO_PROXY http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY

echo "== build"
GOBIN="$work/bin" go install "github.com/juanfont/headscale/cmd/headscale@$HEADSCALE_VERSION"
(cd crates/runnet-tailscale/go && go build -o "$work/bin/testpeer" ./testpeer)
cargo build -q -p runnet-cli --features tailscale
runnet="$root/target/debug/runnet"
hs() { "$work/bin/headscale" -c "$work/headscale.yaml" "$@"; }

cat > "$work/headscale.yaml" <<EOF
server_url: http://127.0.0.1:18080
listen_addr: 127.0.0.1:18080
metrics_listen_addr: 127.0.0.1:19090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: true
noise: { private_key_path: $work/noise.key }
prefixes: { v4: 100.64.0.0/10, v6: "fd7a:115c:a1e0::/48", allocation: sequential }
derp:
  server:
    enabled: true
    region_id: 999
    region_code: hs
    region_name: Headscale test
    stun_listen_addr: 127.0.0.1:3478
    private_key_path: $work/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
database: { type: sqlite, sqlite: { path: $work/db.sqlite } }
dns: { magic_dns: true, base_domain: tailnet.test, override_local_dns: false, nameservers: { global: [] } }
unix_socket: $work/headscale.sock
unix_socket_permission: "0770"
EOF

echo "== headscale"
"$work/bin/headscale" -c "$work/headscale.yaml" serve > "$work/headscale.log" 2>&1 &
pids+=($!)
for _ in $(seq 50); do hs users list >/dev/null 2>&1 && break; sleep 0.2; done
hs users create test >/dev/null
key=$(hs preauthkeys create --user 1 --reusable --expiration 1h | tail -1)

echo "== echo peer"
"$work/bin/testpeer" -dir "$work/peer" -control http://127.0.0.1:18080 -authkey "$key" -hostname echo \
  > "$work/peer.log" 2>&1 &
pids+=($!)
for _ in $(seq 100); do grep -q READY "$work/peer.log" && break; sleep 0.2; done
grep -q READY "$work/peer.log" || fail "echo peer did not come up"

write_config() { # $1 = extra tailscale lines
  cat > "$work/runnet.yaml" <<EOF
version: 1
general:
  mixed: { listen: 127.0.0.1, port: 17890 }
api:
  listen: 127.0.0.1:19091
tailscale:
  hostname: runnet-e2e
  control-url: http://127.0.0.1:18080
$1
rules:
  - FINAL,DIRECT
EOF
}
start_runnet() {
  (cd "$work" && RUST_LOG="${RUST_LOG:-info}" exec "$runnet" run -c runnet.yaml >> runnet.log 2>&1) &
  runnet_pid=$!
  pids+=($runnet_pid)
  for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:19091/ && return; sleep 0.2; done
  fail "runnet did not start"
}
stop_runnet() { kill "$runnet_pid"; wait "$runnet_pid" 2>/dev/null || true; }
state() { curl -s http://127.0.0.1:19091/tailscale | python3 -c 'import json,sys; print(json.load(sys.stdin)["state"])'; }
wait_state() { # $1 = state, $2 = seconds
  for _ in $(seq $(($2 * 5))); do [ "$(state)" = "$1" ] && return; sleep 0.2; done
  fail "tailscale state is $(state), wanted $1"
}
get() { curl -sf -m 15 "$@"; }

echo "== auth key sign-in"
write_config "  auth-key: $key"
start_runnet
wait_state Running 30
peer_ip=$(curl -s http://127.0.0.1:19091/tailscale |
  python3 -c 'import json,sys; print([p for p in json.load(sys.stdin)["peers"] if p["name"]=="echo"][0]["ips"][0])')
echo "echo peer at $peer_ip"

echo "== TCP by IP, IPv6 and MagicDNS name"
[ "$(get -x http://127.0.0.1:17890 "http://$peer_ip/")" = "hello from echo via tailnet" ] || fail "HTTP by IP"
[ "$(get --socks5 127.0.0.1:17890 'http://[fd7a:115c:a1e0::1]/')" = "hello from echo via tailnet" ] || fail "HTTP by IPv6"
[ "$(get --socks5-hostname 127.0.0.1:17890 http://echo.tailnet.test/)" = "hello from echo via tailnet" ] ||
  fail "HTTP by MagicDNS name"

python3 - "$peer_ip" <<'EOF' || fail "TCP echo / UDP echo / routing"
import json, socket, struct, sys, urllib.request
ip = sys.argv[1]
def socks_tcp(host, port):
    s = socket.create_connection(("127.0.0.1", 17890), timeout=15)
    s.sendall(b"\x05\x01\x00"); s.recv(2)
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack(">H", port))
    assert s.recv(10)[1] == 0, "socks connect refused"
    return s
s = socks_tcp("echo.tailnet.test", 7777)
s.sendall(b"x" * 100000)
got = b""
while len(got) < 100000:
    got += s.recv(65536)
assert got == b"x" * 100000, "TCP echo mismatch"
conns = json.load(urllib.request.urlopen("http://127.0.0.1:19091/connections"))["connections"]
assert any(c["chains"] == ["TAILSCALE"] and c["rule"] == "TAILNET" for c in conns), conns
s.close()
print("TCP echo ok (100 kB), routed TAILNET")
for host in (ip, "echo.tailnet.test"):
    t = socket.create_connection(("127.0.0.1", 17890), timeout=10)
    t.sendall(b"\x05\x01\x00"); t.recv(2)
    t.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
    r = t.recv(10); relay = (socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(10)
    try:
        hdr = b"\x00\x00\x00\x01" + socket.inet_aton(host)
    except OSError:
        hdr = b"\x00\x00\x00\x03" + bytes([len(host)]) + host.encode()
    for i in range(3):
        u.sendto(hdr + struct.pack(">H", 7777) + b"udp %d" % i, relay)
        d, _ = u.recvfrom(2048)
        assert d.endswith(b"udp %d" % i), d
    print("UDP echo ok via", host)
EOF

echo "== tailnet traffic stays on TAILSCALE in direct mode"
curl -s -X PATCH -d '{"mode":"direct"}' http://127.0.0.1:19091/configs
[ "$(get --socks5-hostname 127.0.0.1:17890 http://echo.tailnet.test/)" = "hello from echo via tailnet" ] ||
  fail "direct mode"
curl -s -X PATCH -d '{"mode":"rule"}' http://127.0.0.1:19091/configs

echo "== ping"
curl -s -X POST "http://127.0.0.1:19091/tailscale/ping/$peer_ip" | python3 -c '
import json,sys; d=json.load(sys.stdin); assert "latency_ms" in d, d; print("ping %.2f ms" % d["latency_ms"])'

echo "== automatic sign-in from the saved login (no auth key)"
stop_runnet
write_config ""
start_runnet
wait_state Running 20
[ "$(get --socks5-hostname 127.0.0.1:17890 http://echo.tailnet.test/)" = "hello from echo via tailnet" ] ||
  fail "after restart"

echo "== logout, then browser sign-in"
curl -sf -X POST http://127.0.0.1:19091/tailscale/logout
wait_state NeedsLogin 20
curl -sf -X POST http://127.0.0.1:19091/tailscale/login
url=""
for _ in $(seq 50); do
  url=$(curl -s http://127.0.0.1:19091/tailscale | python3 -c 'import json,sys; print(json.load(sys.stdin).get("auth_url",""))')
  [ -n "$url" ] && break
  sleep 0.2
done
[ -n "$url" ] || fail "no auth URL"
echo "auth URL: $url"
hs auth register --user test --auth-id "${url##*/}" >/dev/null
wait_state Running 30
[ "$(get --socks5-hostname 127.0.0.1:17890 http://echo.tailnet.test/)" = "hello from echo via tailnet" ] ||
  fail "after browser sign-in"

echo "PASS: tailscale e2e"
