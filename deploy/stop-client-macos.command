#!/bin/bash
set -euo pipefail

package_dir="$(cd "$(dirname "$0")" && pwd -P)"
pid_file="$HOME/Library/Application Support/TunnelClient/tunnel-client.pid"
pid=""
if [[ -f "$pid_file" && ! -L "$pid_file" ]]; then
  read -r pid < "$pid_file" || true
fi
# 仅向当前用户从同一目录启动的客户端发送退出信号。
if [[ "$pid" =~ ^[1-9][0-9]*$ ]] &&
   [[ "$(ps -p "$pid" -o uid= | tr -d ' ')" == "$(id -u)" ]] &&
   [[ "$(ps -ww -p "$pid" -o command=)" == "$package_dir/tunnel-client -desktop" ]]; then
  kill -TERM "$pid"
else
  echo "未找到匹配的客户端，请在本机面板中点「退出客户端」。"
fi
