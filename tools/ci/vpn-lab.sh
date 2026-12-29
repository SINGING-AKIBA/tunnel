#!/usr/bin/env bash
# Disposable GitHub-hosted VM only. Never run the fixture on a customer server.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ ! -e /opt/tunnel && ! -e /etc/systemd/system/tunnel-server.service ]]
if [[ "$LAB_ID" != smoke && -z "${LAB_HANDOFF:-}" ]]; then
  echo '::error::Temporary handoff unavailable. Start a fresh session from the desktop.'
  exit 1
fi
# Keep the temporary credential out of the environment of child processes.
handoff="${LAB_HANDOFF:-}"
unset LAB_HANDOFF
cd "$RUNNER_TEMP"
sudo -n ./tunnel-server install
cleanup() {
  set +e
  if [[ -f "$RUNNER_TEMP/lab-dns.pid" ]]; then
    sudo -n kill "$(cat "$RUNNER_TEMP/lab-dns.pid")" 2>/dev/null
  fi
  sudo -n systemctl disable --now tunnel-server.service >/dev/null 2>&1
  sudo -n iptables -w -D INPUT -i wg-tunnel-srv -j LAB_INPUT
  sudo -n iptables -w -D INPUT '!' -i lo -p udp --dport 51820 -j DROP
  sudo -n iptables -w -D FORWARD -i wg-tunnel-srv -j LAB_WEB
  sudo -n iptables -w -D FORWARD -o wg-tunnel-srv -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  for chain in LAB_INPUT LAB_WEB; do
    sudo -n iptables -w -F "$chain"
    sudo -n iptables -w -X "$chain"
  done
}
trap cleanup EXIT
# sudo 安装后服务应使用发起安装的运行器账号，配置和密钥也由该账号生成。
service_user="$(systemctl show tunnel-server.service -p User --value)"
[[ "$service_user" == "$(id -un)" ]]
[[ "$(stat -c %u:%g /opt/tunnel)" == "$(id -u):$(id -g)" ]]
/opt/tunnel/tunnel-server -gen-config -wireguard-host 127.0.0.1 -c /opt/tunnel/server.json >/dev/null
printf '%s' "$handoff" | python3 -c '
import json, sys
p="/opt/tunnel/server.json"
with open(p) as f:
    cfg=json.load(f)
cfg.update(bindAddr="127.0.0.1",dashboardAddr="127.0.0.1",
           wireguardIPv4Address="10.251.0.1/16",wireguardIPv4Pool="10.251.1.0/24")
raw=sys.stdin.read()
if raw:
    session=json.loads(raw)
    assert 1024 <= int(session["Endpoint"]) <= 65535 and len(session["Password"])>=24
    cfg["dashboardPwd"]=session["Password"]
    cfg["wireguardEndpoint"]="127.0.0.1:%d" % session["Endpoint"]
with open(p,"w") as f:
    json.dump(cfg,f)
'
# The VM is a test fixture, never a general-purpose Internet exit. Pin DNS
# and permit HTTPS only to the two test origins used by the browser checks.
python3 - <<'PY' > lab-targets
import ipaddress, socket
for host in ("example.com","www.microsoft.com"):
    addresses = [r[4][0] for r in socket.getaddrinfo(host,443,socket.AF_INET,socket.SOCK_STREAM)
                 if ipaddress.ip_address(r[4][0]).is_global]
    if not addresses:
        raise SystemExit("No public test origin")
    print(host,addresses[0])
PY
sudo -n iptables -w -N LAB_INPUT
for proto in tcp udp; do
  sudo -n iptables -w -A LAB_INPUT -s 10.251.1.0/24 -d 10.251.0.1 -p "$proto" --dport 53 -j ACCEPT
done
sudo -n iptables -w -A LAB_INPUT -j DROP
sudo -n iptables -w -I INPUT -i wg-tunnel-srv -j LAB_INPUT
sudo -n iptables -w -I INPUT '!' -i lo -p udp --dport 51820 -j DROP
sudo -n iptables -w -N LAB_WEB
dns=()
while read -r host ip; do
  sudo -n iptables -w -A LAB_WEB -s 10.251.1.0/24 -d "$ip" -p tcp --dport 443 -j ACCEPT
  dns+=("--host-record=$host,$ip")
done < lab-targets
sudo -n iptables -w -A LAB_WEB -j DROP
sudo -n iptables -w -I FORWARD -o wg-tunnel-srv -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo -n iptables -w -I FORWARD -i wg-tunnel-srv -j LAB_WEB
sudo -n ./tunnel-server start
wait_ready() {
  for ((i=0; i<40; i++)); do
    if curl -fsS --noproxy '*' --max-time 2 http://127.0.0.1:7500/login.html >/dev/null 2>&1 &&
       [[ "$(sudo -n wg show wg-tunnel-srv listen-port 2>/dev/null || true)" == 51820 ]] &&
       sudo -n nft list table inet tunnel_wg_nat 2>/dev/null | grep -q masquerade; then
      sudo -n systemctl is-active --quiet tunnel-server.service
      local pid
      pid="$(systemctl show tunnel-server.service -p MainPID --value)"
      [[ "$pid" =~ ^[1-9][0-9]*$ ]]
      [[ "$(awk '/^Uid:/ {print $3}' "/proc/$pid/status")" == "$(id -u)" ]]
      [[ "$(sysctl -n net.ipv4.ip_forward)" == 1 ]]
      return 0
    fi
    sleep 0.5
  done
  echo '::error::Linux service, WireGuard listener or NAT did not become ready'
  return 1
}
wait_ready
if [[ "$LAB_ID" == smoke ]]; then
  # Check the packaged service can restart with the same TLS and WG identity.
  before="$(sudo -n sha256sum /opt/tunnel/control-cert.pem /opt/tunnel/server.json)"
  public_key="$(sudo -n wg show wg-tunnel-srv public-key)"
  sudo -n ./tunnel-server restart
  wait_ready
  [[ "$before" == "$(sudo -n sha256sum /opt/tunnel/control-cert.pem /opt/tunnel/server.json)" ]]
  [[ -n "$public_key" && "$public_key" == "$(sudo -n wg show wg-tunnel-srv public-key)" ]]
  echo 'Linux restart preserved the server configuration and both identities'
fi
sudo -n dnsmasq --conf-file=/dev/null --no-resolv --no-hosts --listen-address=10.251.0.1 \
  --bind-interfaces --pid-file="$RUNNER_TEMP/lab-dns.pid" "${dns[@]}"
while read -r host ip; do
  [[ "$(dig +short +time=2 +tries=1 @10.251.0.1 "$host" A)" == "$ip" ]]
  curl -fsS --noproxy '*' --connect-timeout 8 --max-time 20 --resolve "$host:443:$ip" "https://$host/" >/dev/null
done < lab-targets
echo 'Linux service, kernel WireGuard, NAT and two HTTPS origins ready'
if [[ "$LAB_ID" != smoke ]]; then
  printf '%s' "$handoff" | ./vpnlab -runner
  if sudo -n wg show wg-tunnel-srv latest-handshakes | awk '$2>0 {seen=1} END {exit !seen}'; then
    echo 'Linux recorded a test handshake'
  else
    echo '::warning::No handshake recorded during this session'
  fi
fi
