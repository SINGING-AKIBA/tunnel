#!/bin/bash
set -euo pipefail
umask 077

package_dir="$(cd "$(dirname "$0")" && pwd -P)"
client_binary="$package_dir/tunnel-client"
data_dir="$HOME/Library/Application Support/TunnelClient"
pid_file="$data_dir/tunnel-client.pid"
if [[ ! -x "$client_binary" ]]; then
  echo "找不到可执行的 Tunnel 客户端" >&2
  exit 1
fi
mkdir -p "$data_dir"

# 桌面客户端自行检查是否已有实例，并打开实际面板地址。
nohup env TUNNEL_HOME="$data_dir" "$client_binary" -desktop </dev/null >/dev/null 2>&1 &
pid=$!
sleep 1
if kill -0 "$pid" 2>/dev/null; then
  printf '%s\n' "$pid" > "$pid_file"
else
  wait "$pid"
fi
