#!/usr/bin/env bash
set -euo pipefail

source_binary="${1:-./tunnel-client}"
target_binary="${TUNNEL_CLIENT_BIN:-/usr/local/bin/tunnel-client}"

if [[ ! -f "$source_binary" ]]; then
  echo "找不到客户端二进制: $source_binary" >&2
  exit 1
fi
if ! command -v setcap >/dev/null 2>&1 || ! command -v getcap >/dev/null 2>&1; then
  echo "缺少 setcap/getcap。Debian/Ubuntu 请先安装: sudo apt-get install -y libcap2-bin" >&2
  exit 1
fi

if [[ "$EUID" -eq 0 ]]; then
  install -D -m 0755 "$source_binary" "$target_binary"
  setcap cap_net_admin,cap_net_raw+ep "$target_binary"
else
  sudo install -D -m 0755 "$source_binary" "$target_binary"
  sudo setcap cap_net_admin,cap_net_raw+ep "$target_binary"
fi

capabilities="$(getcap "$target_binary" || true)"
if [[ "$capabilities" != *"cap_net_admin,cap_net_raw+ep"* ]]; then
  echo "未能为客户端设置 CAP_NET_ADMIN: $capabilities" >&2
  exit 1
fi

echo "已安装: $target_binary"
echo "已设置 CAP_NET_ADMIN 和 CAP_NET_RAW；应用代理模式可由普通用户运行，无需每次 sudo。全局代理需要以 root 启动，以便安全配置系统 DNS。"
echo "首次启动: $target_binary -desktop"
echo "默认配置目录: ~/.config/TunnelClient/"
echo "更新客户端二进制后请重新运行本脚本，以恢复文件 capability。"
