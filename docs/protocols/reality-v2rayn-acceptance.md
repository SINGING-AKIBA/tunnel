# REALITY Gate 0：Windows v2rayN 实机验收

本指南使用仓库内的临时验收程序验证真实 v2rayN/Xray 客户端能否连接 Tunnel 自己维护的 REALITY TLS 服务端。它不是生产 listener，不会读取或修改 server.json，也不会持久化私钥、UUID 或 Short ID。

## 验收版本

- Windows 客户端：v2rayN 7.25.6。
- 内核：Xray-core v26.10.10 或更新版本。
- Tunnel 服务端代码：当前分支的 internal/reality 与 internal/reality/tls。
- 必须确认服务端日志中的 hybrid=true，以证明客户端提供了当前版本要求的 X25519MLKEM768 key share。

## 方式 A：在 Windows 本机测试

要求 Windows 已安装 Go 1.27。

在仓库根目录运行：

```powershell
go run ./tools/reality-acceptance
```

程序默认只监听 127.0.0.1:44333，并输出一条临时 vless:// 分享链接和一条 curl 测试命令。

1. 复制程序输出的完整 vless:// 链接。
2. 打开 v2rayN 7.25.6，确认当前 Core 为 Xray v26.10.10 或更新版本。
3. 使用“从剪贴板导入分享链接”添加节点，节点的 Flow 保持为空。
4. 将路由模式切换为 Global，启动该节点。
5. 在 PowerShell 执行程序输出的 curl.exe --socks5-hostname ... 命令。

目标域名固定为 tunnel-reality-test.invalid。该域名属于保留的无效顶级域名，客户端本机无法通过普通 DNS 直连；只有请求确实经过 VLESS 服务端，服务端才会把它映射到本机固定 echo 服务。因此，测试成功不会被本机直连路径误判。

预期输出：

```text
Tunnel REALITY acceptance OK
```

服务端同时应出现：
- REALITY 握手成功，且 hybrid=true；
- VLESS UUID 认证成功，已连接固定测试目标。

如果 hybrid=false，即使 TCP 回显成功，也不能据此通过当前 v2rayN 版本的 Gate 0。

## 方式 B：在 Linux 公网测试机运行，Windows v2rayN 远程连接

如果 Windows 本机没有 Go 环境，可在 Linux 测试机运行服务端，Windows 只运行 v2rayN。

在 Linux 仓库根目录执行：

```bash
go run ./tools/reality-acceptance \
  -listen 0.0.0.0:44333 \
  -public-host YOUR_SERVER_IP \
  -allow-remote
```

将 YOUR_SERVER_IP 替换为该测试机可从 Windows 访问的 IP 或域名。防火墙只临时放行 TCP 44333；不要开放 echo 或 fallback 端口，它们始终只绑定到 127.0.0.1。

随后在 Windows v2rayN 导入 Linux 程序输出的分享链接，并执行程序输出的 curl 命令。如果 v2rayN 本地 SOCKS 端口不是默认的 10808，请在 Linux 启动验收服务时追加 -socks-port，例如：

```bash
go run ./tools/reality-acceptance \
  -listen 0.0.0.0:44333 \
  -public-host YOUR_SERVER_IP \
  -allow-remote \
  -socks-port 10809
```

该参数只影响程序打印的 curl 命令，不改变服务端监听或代理行为。

## 安全边界

- 默认只监听 loopback；监听公网地址必须显式传入 allow-remote。
- 无论监听地址是什么，VLESS 只接受本次启动时随机生成的 UUID。
- 只接受 tunnel-reality-test.invalid 和本次生成的 echo 端口；其他域名、IP、端口一律拒绝。
- REALITY fallback 是本机临时 TLS 服务，不接受客户端指定的 fallback 地址。
- 私钥、UUID 和 Short ID 每次启动随机生成，仅存在进程内；重启后旧分享链接立即失效。
- 验收结束后按 Ctrl+C 停止程序，并移除临时防火墙规则。

## Gate 0 结果记录

请保留以下信息用于 Issue #15 验收记录：

| 项目 | 记录 |
|---|---|
| Windows 版本 | Windows 版本号 |
| v2rayN 版本 | 应为 7.25.6 |
| Xray Core 版本 | 应为 v26.10.10 或更新 |
| Tunnel 提交 | git rev-parse HEAD |
| REALITY 握手 | 成功 / 失败 |
| hybrid key share | true / false |
| VLESS UUID 认证 | 成功 / 失败 |
| TCP 回显 | 成功 / 失败 |
| 服务端日志 | 脱敏后的握手与转发日志 |

只有真实 Windows v2rayN 完成握手且 TCP 回显成功，Gate 0 才算通过。GitHub Actions 中的 Xray 互操作测试不能替代此项产品验收。
