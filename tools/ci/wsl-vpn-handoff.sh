#!/usr/bin/env bash
# Issue #77: isolated WSL2 server / invitation handoff probe, not VPN E2E.
set -euo pipefail
umask 077
binary="$1"
run_dir="$2"
[[ "$run_dir" =~ ^/tmp/tunnel-ci-[0-9]+-[0-9]+$ ]] || exit 2
mkdir -m 700 "$run_dir"
cd "$run_dir"
pid=""
cleanup() {
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  rm -rf -- "$run_dir"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
cp -- "$binary" ./tunnel-server
chmod 700 ./tunnel-server
# Derive the Windows-reachable WSL underlay address from the active IPv4 route.
host="$(ip -j -4 route get 1.1.1.1 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["prefsrc"])')"
# gen-config prints sensitive test credentials: never expose its stdout.
./tunnel-server -gen-config -c "$run_dir/server.json" -wireguard-host "$host" > setup.log 2>&1 || {
  echo 'server initialization failed (credential-bearing log withheld)' >&2
  exit 1
}
./tunnel-server -c "$run_dir/server.json" > server.log 2>&1 &
pid=$!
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
    except (urllib.error.URLError, TimeoutError):
        time.sleep(1)
else:
    raise SystemExit("Linux dashboard authentication/readiness failed")

try:
    invite = post("/api/wireguard/enrollments", {"deviceName": "Windows CI handoff", "ttlSeconds": 300})
except (urllib.error.URLError, TimeoutError):
    raise SystemExit("Linux invitation creation failed")
code = invite.get("code", "")
if not code.startswith("wg1.") or not invite.get("enrollment", {}).get("deviceId"):
    raise SystemExit("Unexpected invitation response")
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
wg show wg-tunnel-srv listen-port >/dev/null
echo 'Linux Tunnel server and real invitation ready (credentials withheld)'
wait "$pid"
