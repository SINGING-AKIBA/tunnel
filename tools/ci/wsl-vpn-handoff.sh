#!/usr/bin/env bash
# Issue #77: isolated WSL2 server / invitation handoff probe, not VPN E2E.
set -Eeuo pipefail
umask 077
stage=prepare
trap 'rc=$?; printf "CI_FIXTURE_FAILURE stage=%s line=%s rc=%s\n" "$stage" "$LINENO" "$rc" >&2' ERR
binary="$1"
run_dir="$2"
[[ "$run_dir" =~ ^/tmp/tunnel-ci-[0-9]+-[0-9]+$ ]] || exit 2
mkdir -m 700 "$run_dir"
cd "$run_dir"
pid=""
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
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  if (( status != 0 )); then
    printf 'CI_FIXTURE_DIAGNOSTIC fixture_exit_code=%s\n' "$status"
    emit_diagnostics || printf 'CI_FIXTURE_DIAGNOSTIC status=collection_failed\n'
  fi
  rm -rf -- "$run_dir"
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
stage=start_server
./tunnel-server -c "$run_dir/server.json" > server.log 2>&1 &
pid=$!
stage=wireguard_readiness
for ((i=0; i<30; i++)); do
  if ! kill -0 "$pid" 2>/dev/null; then
    server_rc=0
    wait "$pid" || server_rc=$?
    pid=""
    printf 'CI_FIXTURE_DIAGNOSTIC server_exit_code=%s\n' "$server_rc"
    echo 'CI_FIXTURE_FAILURE server_exited_before_wireguard'
    exit 1
  fi
  if wg show wg-tunnel-srv listen-port >/dev/null 2>&1; then break; fi
  sleep 1
done
wg show wg-tunnel-srv listen-port >/dev/null
printf 'CI_FIXTURE_STAGE wireguard_interface_present\n'
stage=linux_network_readiness
[[ "$(sysctl -n net.ipv4.ip_forward)" == 1 ]]
nft list table inet tunnel_wg_nat | grep -F 'masquerade' >/dev/null
python3 - <<'PY_PORT'
import json
import subprocess
with open("server.json", encoding="utf-8") as f:
    expected = int(json.load(f)["wireguardEndpoint"].rsplit(":", 1)[1])
listen = subprocess.check_output(["wg", "show", "wg-tunnel-srv", "listen-port"], text=True)
if int(listen) != expected:
    raise SystemExit("CI_FIXTURE_FAILURE wireguard_udp_port_mismatch")
PY_PORT
printf 'CI_FIXTURE_STAGE linux_forwarding_nat_and_udp_listener_ready\n'
stage=invitation_api
# Keep management HTTP on Linux loopback. Create a real invitation using the
# authenticated management API; transfer its secret only inside this same VM.
python3 - <<'PY'
import http.cookiejar
import json
import os
import time
import urllib.error
import urllib.request

with open("server.json") as f:
    cfg = json.load(f)
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
base = "http://127.0.0.1:" + str(cfg["dashboardPort"])

def post(path, data):
    req = urllib.request.Request(base + path, json.dumps(data).encode(),
                                 {"Content-Type": "application/json"}, method="POST")
    with opener.open(req, timeout=3) as response:
        return json.load(response)

for _ in range(30):
    try:
        post("/api/login", {"user": cfg["dashboardUser"], "pwd": cfg["dashboardPwd"]})
        break
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"CI_FIXTURE_FAILURE login_http_status={exc.code}") from None
    except (urllib.error.URLError, TimeoutError):
        time.sleep(1)
else:
    raise SystemExit("CI_FIXTURE_FAILURE dashboard_readiness_timeout")
print("CI_FIXTURE_STAGE dashboard_authenticated", flush=True)

try:
    invite = post("/api/wireguard/enrollments", {"userId": "ci-handoff-user", "deviceName": "Windows CI handoff", "ttlSeconds": 300})
except urllib.error.HTTPError as exc:
    raise SystemExit(f"CI_FIXTURE_FAILURE invitation_http_status={exc.code}") from None
except (urllib.error.URLError, TimeoutError):
    raise SystemExit("CI_FIXTURE_FAILURE invitation_transport") from None
code = invite.get("code", "")
if not code.startswith("wg1.") or not invite.get("enrollment", {}).get("deviceId"):
    raise SystemExit("CI_FIXTURE_FAILURE unexpected_invitation_response")
# Only endpoint data may enter GitHub Actions outputs. Invitation is a separate
# root-only temporary file; Windows reads it into memory, never prints it.
with open("invitation.secret", "x") as f:
    f.write(code)
metadata = {"serverAddr": cfg["wireguardEndpoint"].rsplit(":", 1)[0],
            "serverPort": cfg["bindPort"],
            "wireguardEndpoint": cfg["wireguardEndpoint"]}
with open("endpoint.tmp", "x") as f:
    json.dump(metadata, f)
os.rename("endpoint.tmp", "endpoint.json")
PY
printf 'CI_FIXTURE_STAGE invitation_ready\n'
stage=serve
wait "$pid"
