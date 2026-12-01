#!/bin/bash
set -euo pipefail

package_dir="$(cd "$(dirname "$0")" && pwd)"
client_binary="$package_dir/tunnel-client"
data_dir="$HOME/Library/Application Support/TunnelClient"
current_user="$(id -un)"

if [[ ! -x "$client_binary" ]]; then
  echo "找不到可执行文件: $client_binary" >&2
  exit 1
fi

osascript - "$client_binary" "$data_dir" "$current_user" <<'APPLESCRIPT'
on run argv
	set clientPath to quoted form of (item 1 of argv)
	set dataPath to quoted form of (item 2 of argv)
	set logPath to quoted form of ((item 2 of argv) & "/client.log")
	set pidPath to quoted form of ((item 2 of argv) & "/tunnel-client.pid")
	set userName to quoted form of (item 3 of argv)
	set shellCommand to "mkdir -p " & dataPath & " && chown " & userName & ":staff " & dataPath & " && chmod 700 " & dataPath & " && (nohup env TUNNEL_HOME=" & dataPath & " TUNNEL_NO_BROWSER=1 " & clientPath & " -desktop > " & logPath & " 2>&1 < /dev/null & echo $! > " & pidPath & ")"
	do shell script shellCommand with administrator privileges
end run
APPLESCRIPT

ready=0
for attempt in $(seq 1 20); do
  if nc -z 127.0.0.1 7400 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
osascript - "$data_dir" "$current_user" <<'APPLESCRIPT'
on run argv
	set dataPath to quoted form of (item 1 of argv)
	set userName to quoted form of (item 2 of argv)
	set shellCommand to "chown -R " & userName & ":staff " & dataPath & " && chmod 700 " & dataPath & " && find " & dataPath & " -type f -exec chmod 600 {} \\;"
	do shell script shellCommand with administrator privileges
end run
APPLESCRIPT

if [[ "$ready" -ne 1 ]]; then
  echo "Tunnel 客户端未能在 20 秒内启动，请检查日志: $data_dir/client.log" >&2
  tail -n 60 "$data_dir/client.log" >&2 || true
  exit 1
fi

open "http://127.0.0.1:7400"
