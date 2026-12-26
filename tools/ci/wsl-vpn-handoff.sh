#!/usr/bin/env bash
# Issue #77: isolated WSL2 server and a controlled application-proxy network target.
set -Eeuo pipefail
umask 077
stage=prepare
trap 'rc=$?; printf "CI_FIXTURE_FAILURE stage=%s line=%s rc=%s\n" "$stage" "$LINENO" "$rc" >&2' ERR
binary="$1"
run_dir="$2"
profile="${3:-isolated}"
[[ "$profile" == isolated || "$profile" == web || "$profile" == global ]] || exit 2
[[ "$run_dir" =~ ^/tmp/tunnel-ci-[0-9]+-[0-9]+$ ]] || exit 2
mkdir -m 700 "$run_dir"
cd "$run_dir"
pid=""
exit_pid=""
dns_pid=""
origin_pid=""
dns_rules=0
exit_netns=""
initial_forwarding=""
network_verified=0
forward_policy=""
# Keep diagnostic evidence in the Actions job log, not credential-bearing files.
# Emit only fixed categories and OS error names; never forward raw log text.
emit_diagnostics() {
  python3 - <<'PY_DIAGNOSTIC'
from pathlib import Path

categories = (
    ("初始化 WireGuard 控制面失败", "registry"),
    ("初始化 WireGuard 数据面失败", "wireguard_backend"),
    ("WireGuard 服务端配置不完整", "wireguard_readiness"),
    ("WireGuard 数据面不可用", "wireguard_backend"),
    ("控制连接 TLS 身份", "control_tls"),
    ("同步 WireGuard peer 失败", "peer_sync"),
    ("初始化 Linux 网络 backend 失败", "linux_network"),
    ("Linux 网络 backend 未初始化", "linux_network"),
    ("应用 Linux 网络配置失败", "linux_network_apply"),
    ("read forwarding sysctl", "forwarding_read"),
    ("enable forwarding sysctl", "forwarding_write"),
    ("install WireGuard NAT rules", "nat_install"),
    ("validate WAN interface", "nat_wan_validate"),
    ("validate WireGuard interface", "nat_wg_validate"),
    ("validate IPv4 network", "nat_ipv4_validate"),
    ("validate IPv6 network", "nat_ipv6_validate"),
    ("监听客户端端口", "control_listener"),
    ("管理面板监听", "dashboard_listener"),
    ("管理面板启动失败", "dashboard_listener"),
    ("服务端运行出错", "server_run"),
    ("生成配置文件失败", "config_init"),
)
reasons = (
    ("operation not supported", "operation_not_supported"),
    ("protocol not supported", "protocol_not_supported"),
    ("address family not supported", "address_family_not_supported"),
    ("operation not permitted", "operation_not_permitted"),
    ("permission denied", "permission_denied"),
    ("no such device", "no_such_device"),
    ("no such file or directory", "no_such_file"),
    ("invalid argument", "invalid_argument"),
    ("address already in use", "address_in_use"),
    ("cannot assign requested address", "address_unavailable"),
    ("file exists", "file_exists"),
    ("not found", "not_found"),
    ("read-only file system", "read_only_filesystem"),
    ("network is unreachable", "network_unreachable"),
    ("connection refused", "connection_refused"),
    ("timed out", "timeout"),
    ("syntax error", "syntax_error"),
    ("could not process rule", "nft_rule_error"),
    ("could not add rule", "nft_rule_error"),
    ("nftables", "nftables"),
    ("nft ", "nftables"),
    ("netlink", "netlink"),
    ("forward", "forwarding"),
    ("sysctl", "sysctl"),
    ("private key", "private_key"),
    ("私钥", "private_key"),
)
for source, filename in (("setup", "setup.log"), ("server", "server.log")):
    path = Path(filename)
    if not path.is_file():
        print(f"CI_FIXTURE_DIAGNOSTIC source={source} status=missing", flush=True)
        continue
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    print(f"CI_FIXTURE_DIAGNOSTIC source={source} lines={len(lines)}", flush=True)
    seen = set()
    for line in lines:
        found = [label for marker, label in categories if marker in line]
        if not found and not any(marker in line.lower() for marker in ("error", "panic:", "fatal", "失败", "出错")):
            continue
        reason = next((label for marker, label in reasons if marker in line.lower()), "unclassified")
        for category in found or ["other_error"]:
            seen.add((category, reason))
    for category, reason in sorted(seen):
        print(f"CI_FIXTURE_DIAGNOSTIC source={source} category={category} reason={reason}", flush=True)
    if not seen:
        print(f"CI_FIXTURE_DIAGNOSTIC source={source} status=no_matching_errors", flush=True)
PY_DIAGNOSTIC
}
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || status=1
  fi
  if [[ -n "$forward_policy" ]]; then
    # The server owns its jump and chain. It must remove them on shutdown.
    if [[ "$(iptables -S)" != "$(cat firewall.expected)" ]]; then
      echo 'CI_FIXTURE_FAILURE wireguard_network_cleanup'
      status=1
    fi
    if [[ "$profile" == global ]]; then
      iptables -D FORWARD -j DOCKER-USER || status=1
      iptables -D DOCKER-USER -j RETURN || status=1
      iptables -X DOCKER-USER || status=1
    fi
    iptables -P FORWARD "$forward_policy" || status=1
  fi
  if (( network_verified )); then
    local tables
    if ! tables="$(nft list tables)" ||
       grep -Fxq 'table inet tunnel_wg_nat' <<<"$tables" ||
       ip link show dev wg-tunnel-srv >/dev/null 2>&1 ||
       [[ "$(sysctl -n net.ipv4.ip_forward)" != "$initial_forwarding" ]]; then
      echo 'CI_FIXTURE_FAILURE wireguard_network_cleanup'
      status=1
    else
      echo 'CI_FIXTURE_STAGE wireguard_network_cleanup_verified'
    fi
  fi
  if (( dns_rules )); then
    if ! nft delete table inet tunnel_ci_dns; then
      echo 'CI_FIXTURE_FAILURE dns_fixture_cleanup'
      status=1
    fi
  fi
  if [[ -n "$dns_pid" ]]; then
    kill -TERM "$dns_pid" 2>/dev/null || true
    wait "$dns_pid" || true
  fi
  if [[ -n "$exit_pid" ]]; then
    kill -TERM "$exit_pid" 2>/dev/null || true
    wait "$exit_pid" || true
  fi
  if [[ -n "$origin_pid" ]]; then
    kill -TERM "$origin_pid" 2>/dev/null || true
    wait "$origin_pid" || true
  fi
  if [[ -n "$exit_netns" ]]; then
    ip netns del "$exit_netns" || status=1
  fi
  if (( status != 0 )); then
    printf 'CI_FIXTURE_DIAGNOSTIC fixture_exit_code=%s\n' "$status"
    emit_diagnostics || printf 'CI_FIXTURE_DIAGNOSTIC status=collection_failed\n'
  fi
  rm -rf -- "$run_dir"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
cp -- "$binary" ./tunnel-server
chmod 700 ./tunnel-server
stage=route
# Derive the Windows-reachable WSL underlay address from the active IPv4 route.
host="$(ip -j -4 route get 1.1.1.1 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["prefsrc"])')"
stage=initialize
# gen-config prints sensitive test credentials: never expose its stdout.
./tunnel-server -gen-config -c "$run_dir/server.json" -wireguard-host "$host" > setup.log 2>&1 || {
  echo 'server initialization failed (credential-bearing log withheld)' >&2
  exit 1
}
printf 'CI_FIXTURE_STAGE initialized\n'
stage=udp_underlay
# Before starting WireGuard, prove both directions on its actual underlay
# address and port. This echo proves reachability, not a WireGuard handshake.
python3 - <<'PY_UDP'
import json
import os
import secrets
import socket
import time

with open("server.json", encoding="utf-8") as f:
    endpoint = json.load(f)["wireguardEndpoint"]
host, raw_port = endpoint.rsplit(":", 1)
port = int(raw_port)
nonce = secrets.token_hex(16)
challenge = nonce.encode("ascii")
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
    listener.bind((host, port))
    with open("udp-probe.tmp", "x", encoding="utf-8") as f:
        json.dump({"host": host, "port": port, "nonce": nonce}, f)
    os.rename("udp-probe.tmp", "udp-probe.json")
    deadline = time.monotonic() + 30
    matched = False
    while (remaining := deadline - time.monotonic()) > 0:
        listener.settimeout(remaining)
        try:
            data, peer = listener.recvfrom(128)
        except TimeoutError:
            break
        if secrets.compare_digest(data, challenge):
            listener.sendto(b"tunnel-ci:" + challenge, peer)
            matched = True
            break
    if not matched:
        raise SystemExit("CI_FIXTURE_FAILURE udp_underlay_timeout")
PY_UDP
rm -f -- udp-probe.json
printf 'CI_FIXTURE_STAGE udp_underlay_roundtrip\n'
stage=controlled_exit
if [[ "$profile" != isolated ]]; then
  # Dedicated hosted WSL guest only. Test both supported iptables layouts.
  [[ "$(uname -r)" == *WSL2* ]]
  case "$(iptables -S FORWARD)" in
    '-P FORWARD ACCEPT') forward_policy=ACCEPT ;;
    '-P FORWARD DROP') forward_policy=DROP ;;
    *) exit 1 ;;
  esac
  iptables -P FORWARD DROP
  if [[ "$profile" == global ]]; then
    iptables -N DOCKER-USER
    iptables -A FORWARD -j DOCKER-USER
    iptables -A DOCKER-USER -j RETURN
  fi
  iptables -S > firewall.expected
fi
if [[ "$profile" != web ]]; then
ip netns add tunnel-ci-exit
exit_netns=tunnel-ci-exit
ip link add tunnel-wan type veth peer name tunnel-target netns "$exit_netns"
ip address add 198.18.77.1/30 dev tunnel-wan
ip link set tunnel-wan up
ip -n "$exit_netns" address add 198.18.77.2/30 dev tunnel-target
ip -n "$exit_netns" link set tunnel-target up
if [[ "$profile" == global ]]; then
  # A full Windows tunnel also captures the nested VM's NAT uplink. Use two
  # genuine A records for the same HTTPS origin. Only the upstream address
  # has a host WAN route. Edge must reach the other through the product's
  # WireGuard, filter, and SNAT. The fixture never terminates or decrypts TLS.
  python3 - <<'PY_ORIGIN'
import ipaddress, socket
ips = sorted({item[4][0] for item in socket.getaddrinfo("example.com", 443, socket.AF_INET)
              if ipaddress.ip_address(item[4][0]).is_global})
assert len(ips) >= 2
for name, addr in zip(("origin.ip", "edge.ip"), ips):
    with open(name, "x", encoding="ascii") as f:
        f.write(addr)
PY_ORIGIN
  origin="$(cat origin.ip)"
  edge="$(cat edge.ip)"
  for addr in 1.1.1.1 1.0.0.1 "$edge"; do
    ip -n "$exit_netns" address add "$addr/32" dev tunnel-target
    ip route add "$addr/32" via 198.18.77.2 dev tunnel-wan
  done
  socat "UNIX-LISTEN:$run_dir/origin.sock,fork,mode=0600" "TCP4:$origin:443,connect-timeout=5" > origin.log 2>&1 &
  origin_pid=$!
  ip netns exec "$exit_netns" socat "TCP4-LISTEN:443,bind=$edge,reuseaddr,fork,range=198.18.77.1/32" \
    "UNIX-CONNECT:$run_dir/origin.sock" > exit.log 2>&1 &
  exit_pid=$!
  # Both explicitly permitted resolvers exist only on this test WAN. An
  # external domain query must never escape the controlled DNS fixture.
  ip netns exec "$exit_netns" dnsmasq --no-daemon --user=root --no-resolv --no-hosts \
    --listen-address=1.1.1.1,1.0.0.1 --bind-interfaces --local=/example.com/ \
    --address="/example.com/$edge" --log-queries --log-facility=- > resolver.log 2>&1 &
  dns_pid=$!
  for ((i=0; i<25; i++)); do
    if [[ -S origin.sock ]] && ip netns exec "$exit_netns" ss -H -ltn 'sport = :443' | grep -F "$edge:443" >/dev/null; then break; fi
    sleep 0.2
  done
  kill -0 "$origin_pid" "$exit_pid" "$dns_pid"
  test -S origin.sock
else
# The exit namespace has only a connected route, no route back to the VPN
# pool or Windows. It must see the Linux WAN source after translation.
ip netns exec "$exit_netns" python3 - > exit.log 2>&1 <<'PY_EXIT' &
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Echo(BaseHTTPRequestHandler):
    timeout = 4

    def event(self, name):
        if self.path == "/echo":
            with open("exit.events", "a", encoding="ascii") as f:
                f.write(name + "\n")

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if self.path not in ("/echo", "/health") or not 0 < size <= 8192:
            self.send_error(400)
            return
        self.event("headers")
        data = self.rfile.read(size).decode("ascii")
        if len(data) != size:
            return
        self.event("payload")
        body = json.dumps({"payload": data, "source": self.client_address[0]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.event("reply")
    def log_message(self, *args):
        pass

with ThreadingHTTPServer(("198.18.77.2", 18080), Echo) as server:
    with open("exit.ready", "x", encoding="utf-8"):
        pass
    server.serve_forever()
PY_EXIT
exit_pid=$!
for ((i=0; i<10; i++)); do
  if [[ -f exit.ready ]]; then break; fi
  kill -0 "$exit_pid"
  sleep 1
done
test -f exit.ready
fi
python3 - <<'PY_WAN'
import json
import os
with open("server.json", encoding="utf-8") as f:
    cfg = json.load(f)
cfg["wireguardWANInterface"] = "tunnel-wan"
with open("server.tmp", "x", encoding="utf-8") as f:
    json.dump(cfg, f)
os.replace("server.tmp", "server.json")
PY_WAN
printf 'CI_FIXTURE_STAGE isolated_exit_listening\n'
stage=dns_fixture
if [[ "$profile" == isolated ]]; then
# Answer only the isolated test zone. Redirect *only* DNS packets already
# carried by the fixture WireGuard interface; never change Windows DNS, /etc
# resolvers, or any production traffic. The product NAT still supplies SNAT.
ip netns exec "$exit_netns" dnsmasq --no-daemon --user=root --no-resolv --no-hosts \
  --listen-address=198.18.77.2 --bind-interfaces --local=/tunnel-ci.test/ \
  --address=/tunnel-ci.test/198.18.77.2 --log-queries \
  --log-facility=- > resolver.log 2>&1 &
dns_pid=$!
for ((i=0; i<10; i++)); do
  if ip netns exec "$exit_netns" ss -H -lun 'sport = :53' | grep -F '198.18.77.2:53' >/dev/null; then break; fi
  kill -0 "$dns_pid"
  sleep 1
done
ip netns exec "$exit_netns" ss -H -lun 'sport = :53' | grep -F '198.18.77.2:53' >/dev/null
nft -f - <<'NFT_DNS'
add table inet tunnel_ci_dns
# 仅在隔离环境的隧道入口模拟主 DNS 无响应，记录主备请求，再将备用请求转给本地测试区。
add chain inet tunnel_ci_dns failover { type filter hook prerouting priority -110; policy accept; }
add rule inet tunnel_ci_dns failover iifname "wg-tunnel-srv" ip daddr 1.1.1.1 meta l4proto { udp, tcp } th dport 53 counter drop
add rule inet tunnel_ci_dns failover iifname "wg-tunnel-srv" ip daddr 1.0.0.1 meta l4proto { udp, tcp } th dport 53 counter
add chain inet tunnel_ci_dns redirect_dns { type nat hook prerouting priority dstnat; policy accept; }
add rule inet tunnel_ci_dns redirect_dns iifname "wg-tunnel-srv" meta nfproto ipv4 udp dport 53 dnat ip to 198.18.77.2
add rule inet tunnel_ci_dns redirect_dns iifname "wg-tunnel-srv" meta nfproto ipv4 tcp dport 53 dnat ip to 198.18.77.2
NFT_DNS
dns_rules=1
fi
printf 'CI_FIXTURE_STAGE isolated_dns_ready\n'
fi

start_server() {
  ./tunnel-server -c "$run_dir/server.json" >> server.log 2>&1 &
  pid=$!
}
stop_server() {
  kill -TERM "$pid"
  wait "$pid"
  pid=""
}
# WireGuard is configured before Server.Run applies forwarding and NAT and
# opens the control listener. Require all of them in the same polling round.
wait_server_ready() {
  local deadline=$((SECONDS + $1)) listen server_rc=0
  while true; do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || server_rc=$?
      pid=""
      printf 'CI_FIXTURE_DIAGNOSTIC server_exit_code=%s\n' "$server_rc"
      echo 'CI_FIXTURE_FAILURE server_exited_before_wireguard'
      return 1
    fi
    if listen="$(wg show wg-tunnel-srv listen-port 2>/dev/null)"; then
      if [[ "$stage" == wireguard_readiness ]]; then
        printf 'CI_FIXTURE_STAGE wireguard_interface_present\n'
        stage=linux_network_readiness
      fi
      if [[ "$listen" == "$udp_port" ]] &&
         ss -H -lun "sport = :$udp_port" | grep . >/dev/null &&
         [[ "$(sysctl -n net.ipv4.ip_forward)" == 1 ]] &&
         nft list table inet tunnel_wg_nat 2>/dev/null | grep -F 'masquerade' >/dev/null &&
         ss -H -ltnp "sport = :$control_port" | grep -F "pid=$pid," >/dev/null; then
        return 0
      fi
    fi
    if (( SECONDS >= deadline )); then
      if [[ -n "$listen" && "$listen" != "$udp_port" ]]; then
        echo 'CI_FIXTURE_FAILURE wireguard_udp_port_mismatch'
      fi
      return 1
    fi
    sleep 1
  done
}
stage=start_server
ports="$(python3 - <<'PY_PORT'
import json
with open("server.json", encoding="utf-8") as f:
    cfg = json.load(f)
print(int(cfg["bindPort"]), int(cfg["wireguardEndpoint"].rsplit(":", 1)[1]))
PY_PORT
)"
read -r control_port udp_port <<<"$ports"
initial_forwarding="$(sysctl -n net.ipv4.ip_forward)"
start_server
stage=wireguard_readiness
# Leave time for the dashboard within the launcher's 25-second startup wait.
wait_server_ready 20
network_verified=1
printf 'CI_FIXTURE_STAGE linux_forwarding_nat_and_udp_listener_ready\n'
stage=dashboard_readiness
# Transfer only the isolated management login into the Windows test process.
# The browser creates and consumes the invitation, not this launcher.
python3 - <<'PY_PANEL'
import json
import os
import time
import urllib.error
import urllib.request

with open("server.json", encoding="utf-8") as f:
    cfg = json.load(f)
panel_port = cfg["dashboardPort"]
for _ in range(30):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{panel_port}/", timeout=2) as response:
            if response.status == 200:
                break
    except (urllib.error.URLError, TimeoutError):
        pass
    time.sleep(1)
else:
    raise SystemExit("CI_FIXTURE_FAILURE dashboard_readiness_timeout")
with open("panel.secret", "x", encoding="utf-8") as f:
    json.dump({"port": panel_port, "user": cfg["dashboardUser"], "password": cfg["dashboardPwd"]}, f)
metadata = {"serverAddr": cfg["wireguardEndpoint"].rsplit(":", 1)[0],
            "serverPort": cfg["bindPort"],
            "wireguardEndpoint": cfg["wireguardEndpoint"]}
with open("endpoint.tmp", "x", encoding="utf-8") as f:
    json.dump(metadata, f)
os.rename("endpoint.tmp", "endpoint.json")
PY_PANEL
printf 'CI_FIXTURE_STAGE dashboard_ready\n'
stage=serve
while [[ ! -f shutdown ]]; do
  kill -0 "$pid"
  if [[ -f stop-server && ! -f server-stopped ]]; then
    stage=server_restart
    stop_server
    touch server-stopped
    until [[ -f start-server || -f shutdown ]]; do sleep 1; done
    if [[ -f shutdown ]]; then break; fi
    start_server
    stage=restart_network_readiness
    wait_server_ready 12
    printf 'CI_FIXTURE_STAGE restarted_forwarding_and_nat_ready\n'
    stage=restart_origin_health
    if [[ "$profile" == isolated ]]; then
    # Run inside Linux to avoid passing Python source through Windows command-line quoting.
    python3 - <<'PY_RESTART_HEALTH'
import json
import urllib.request as http

client = http.build_opener(http.ProxyHandler({}))
request = http.Request("http://198.18.77.2:18080/health", data=b"fixture-health")
try:
    with client.open(request, timeout=3) as response:
        data = json.load(response)
except (OSError, ValueError):
    raise SystemExit("CI_FIXTURE_FAILURE restart_origin_request_failed") from None
if data != {"payload": "fixture-health", "source": "198.18.77.1"}:
    raise SystemExit("CI_FIXTURE_FAILURE restart_origin_response_mismatch")
PY_RESTART_HEALTH
    fi
    touch restarted-healthy
    stage=serve
  fi
  sleep 1
done
