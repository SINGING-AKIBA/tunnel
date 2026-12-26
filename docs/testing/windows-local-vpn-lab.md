# 从本机 Windows 联调 GitHub Actions 上的 Linux 服务端

这项手动测试用一台临时 Ubuntu 虚拟机启动仓库里的 Linux 服务端，Windows 端运行独立的桌面客户端。每次最多 40 分钟，专用于验证应用代理。持续部署和 Windows 全局模式需要单独的测试环境。

## 启动前

- 使用已登录 GitHub CLI 的 Windows x64 电脑。账户需要能触发本仓库的 Actions 任务、创建并删除临时仓库 Secret。已验证 GitHub CLI 2.102.0，要求 `gh workflow run` 能返回这次新建的运行链接。
- 原桌面客户端必须已保存可用的 Tunnel 公网中转地址、端口映射令牌和核对过的控制 TLS 指纹。仅凭 VPN 设备注册无法发布映射。中转需允许新增一个 TCP 和一个 UDP 映射。
- 保持普通上网方式，避免同时启用其他全局 VPN。允许当前用户通过 Windows UAC 创建临时 Wintun 网卡。
- 可先在 GitHub 的 **Windows Linux VPN internet access** 工作流里选择包含联调代码的分支，填写 `lab_id` 为 `smoke`，单独检查 Linux 安装。留空仍会执行原有的三组 Windows + WSL2 测试。

## 开始测试

1. 将独立联调包完整解压，双击 **start-vpn-lab.cmd**，保留控制台窗口。启动器用当前用户的 GitHub CLI 创建临时会话并显示运行链接。
2. 等待 Linux 回连，确认 UAC。桌面端使用单独的临时配置和随机面板端口。只在这台电脑上查看自动打开的面板凭据。不要发送该文件或复制整个测试目录。
3. 在新面板确认应用代理已握手，点击网页检测。启动器会通过两个应用代理分别读取 Example Domain 页面并报告结果。
4. 如需手动验证，使用控制台显示的本机端口。SOCKS5 需开启代理端解析域名，例如 curl 的 `socks5h`。HTTP 代理使用 CONNECT。不要改系统代理或切换到全局模式。
5. 在测试面板点退出，或者回到启动器按 **Ctrl+C**。临时客户端停止后，映射和配置会被释放。Linux 收到断连后约半分钟退出，CI 另设运行超时。请勿直接结束进程。

只测试 [Example Domain](https://example.com/) 和 [Microsoft](https://www.microsoft.com/) 的 HTTPS 主文档。Linux 用本轮固定的 DNS 记录和目的地址限制流量。页面中的其他域名或第三方资源可能加载失败。本测试不能替代自有服务器的安全组、公司 DNS、实际业务网站和全局代理验收。

## 数据与权限

本机新建的临时进程只读取原客户端中的中转地址、端口、令牌和证书指纹。长期令牌只发给原中转并验证其 TLS 身份。启动器不会改写原客户端配置。公网 TCP 映射连接临时接入服务，公网 UDP 映射用于测试数据通路。管理面板只在回环地址监听。

每次新建随机命名的 `TUNNEL_VPN_LAB_…` 仓库 Secret。它包含中转连接地址、端口以及为本轮新生成的临时身份信息。工作流的普通输入只有随机编号。Linux 使用临时凭据完成回连后，启动器即删除该 Secret，异常退出时重试。若在准备阶段被强制结束，请核对 Actions Secrets 并仅清理对应的临时项。仓库日志和构件不应包含配置、邀请码、设备密钥或长期令牌。

当公网 UDP 探测未收到双向确认时，启动器使用 Tunnel 自带的数据报封帧，通过已验证的 TCP 路径承载 WireGuard 数据包。此时即便网页通过，也需另查公网 UDP 放行。工作流不会自动循环、续期或修改原中转的防火墙。

## 从源码准备启动器

在仓库根目录，从已核验的 Windows x64 原生包取出 `tunnel-client.exe`、`wintun.dll`、`WINTUN-COPYING` 和 `WINTUN-NOTICE.txt` 到独立目录 `dist\VPN-Lab`，再在 PowerShell 执行下列命令。

```powershell
go test ./tools/vpnlab
go build -trimpath -o dist/VPN-Lab/vpnlab.exe ./tools/vpnlab
Copy-Item -LiteralPath deploy/start-vpn-lab.cmd,internal/client/web/jsqr.LICENSE,internal/server/web/qrcode.LICENSE,docs/testing/windows-local-vpn-lab.md -Destination dist/VPN-Lab
```

当前启动脚本使用联调分支。合入主分支后可直接运行 `vpnlab.exe -desktop -ref master`。仅准备独立客户端目录时可再加 `-prepare-only`，该选项不会请求管理员权限，使用者应先退出自己启动的客户端再结束联调。
