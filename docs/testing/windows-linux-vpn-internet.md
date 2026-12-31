# Windows 客户端与 Linux VPN 出口验收

在 GitHub Actions 中选择 [Windows Linux VPN internet access](../../.github/workflows/windows-linux-vpn-handoff.yml)，点击 Run workflow 并选择待验证分支，留空 `lab_id`。下面的三组测试都在一次性 GitHub Windows 运行器上执行。全局模式会切换整机路由和 DNS，不能在日常办公电脑上直接运行这些脚本。

如需在自己的 Windows 电脑上测试应用代理，请使用[临时 Linux 联调环境](windows-local-vpn-lab.md)。该模式在独立的 Ubuntu 运行器安装服务端，不会同时启动下面的三组测试。

所有组都启动 Windows 桌面客户端和 WSL2 中的 Linux 服务端。Edge 登录两个面板，从服务端生成二维码，在客户端读取图片并连接。测试检查设备注册及两端握手。应用模式要求状态为 `userspace=true`、系统接口名为空且 Windows 未新增隧道网卡。全局模式要求 Wintun 网卡、IPv4 MTU 1420 和路由均已生效，断开后网卡和关联路由已移除。二维码、凭据和浏览器原始错误不会作为联调结果上传。

| 组别 | 验收依据 |
| --- | --- |
| `isolated` | 目标在独立网络命名空间。Windows 直连失败，SOCKS5 与普通 HTTP 共用一个端口，另一个端口测试 HTTP CONNECT。三种请求都要验证 DNS、流量计数、响应内容和 Linux 转换后的源地址。还覆盖全局模式、目录初始化、端口冲突、服务端重启、自动重连、设备撤销和网络清理。 |
| `web` | 从不含 `wintun.dll` 的目录启动客户端。独立 Linux 主机的 FORWARD 默认丢弃。固定 IP 请求超时，丢包增加。管理员使用面板预设放行后，客户端 HTTPS 检测通过，Edge 通过两种应用代理访问公网，验证真实 DNS、证书和页面标题。撤销后恢复原规则且请求再次失败。 |
| `global` | 建立与 Docker 相同的 DOCKER-USER 转发链结构。全局模式在放行前握手成功但请求被丢弃，放行后 Edge 无需配置代理即可完成 HTTPS 访问。核对隧道 DNS 查询来源和 TCP 443 双向计数，切回应用代理并撤销策略。 |

## 全局组的网络边界

WSL2 的公网出口经过同一台 Windows 运行器。直接使用其默认出口时，Windows 开启全局模式会把 Linux 发出的包再次送回隧道。为避免循环，测试先从 `example.com` 的公网 A 记录选出两个不同的 IPv4 地址。

测试 WAN 内的受控 DNS 为 Edge 返回其中一个地址，另一地址只用于 Linux 出口。Windows 运行器为后者保留一条临时主机路由，完成后删除。测试 WAN 的 TCP 中继只接受经过 Linux SNAT 的连接，只转到固定的公网 HTTPS 站点。TLS 由 Edge 与公网站点直接协商，测试不会安装根证书或关闭证书校验。客户端使用产品原有的全局路由、DNS 和 WFP 断线保护。

该组验证的是指定站点和上述 DNS 路径。实际部署的云安全组、企业 DNS、物理网卡和其他过滤驱动仍需在现场核实。操作步骤见[服务端说明](../../deploy/README.md#处理已握手但网页打不开)。
