#!/bin/bash
set -euo pipefail

package_dir="$(cd "$(dirname "$0")" && pwd)"
client_binary="$package_dir/tunnel-client"
data_dir="/Library/Application Support/TunnelClient"
current_user="$(id -un)"

if [[ ! -x "$client_binary" ]]; then
  echo "找不到可执行文件: $client_binary" >&2
  exit 1
fi

osascript - "$client_binary" "$data_dir" <<'APPLESCRIPT'
on run argv
	set clientPath to quoted form of (item 1 of argv)
	set dataPath to quoted form of (item 2 of argv)
	set logPath to quoted form of ((item 2 of argv) & "/client.log")
	set pidPath to quoted form of ((item 2 of argv) & "/tunnel-client.pid")
	set shellCommand to "mkdir -p " & dataPath & " && chgrp staff " & dataPath & " && chmod 750 " & dataPath & " && (nohup env TUNNEL_HOME=" & dataPath & " TUNNEL_NO_BROWSER=1 " & clientPath & " -desktop > " & logPath & " 2>&1 < /dev/null & echo $! > " & pidPath & ")"
	do shell script shellCommand with administrator privileges
end run
APPLESCRIPT

for attempt in $(seq 1 20); do
  if nc -z 127.0.0.1 7400 2>/dev/null; then
    break
  fi
  sleep 1
done
open "http://127.0.0.1:7400"
