# Issue #77：Windows 应用代理端到端验收

- 状态：**隔离 CI 自动化验收通过**；真实 Windows 电脑与生产 Linux 服务端仍需独立验收。
- 验证日期：2026-12-06；代码提交：`ed50b86023ae790377f7ddc4e853524d88998b91`。
- 范围：现有 [Issue #77](https://github.com/SINGING-AKIBA/tunnel/issues/77)／[PR #78](https://github.com/SINGING-AKIBA/tunnel/pull/78)，从 `test/issue-77-windows-vpn-e2e` 向 `dev`。验证 Windows 应用代理，不涵盖 Windows 全局代理或物理摄像头扫码。

## 验收证据

[Windows + WSL2 实测](https://github.com/SINGING-AKIBA/tunnel/actions/runs/47629736250/job/146019271679)使用同一 Windows hosted runner 中的真实打包客户端（含 Wintun）与 WSL2 核心 WireGuard 服务端。服务端控制通道为 TCP 7000，WireGuard 数据通道为 UDP 51820；测试目标及 DNS 在独立 Linux 网络命名空间中。

| 检查 | 已验证 |
| --- | --- |
| Linux 启动和下层网络 | 安装实际 nftables NAT、开启转发、监听 WireGuard；Windows 到 Linux 实测 TCP 可达和 UDP 双向包往返。UDP 探测不等同握手。 |
| 首次登录 | 服务端管理 UI 实际生成一次性邀请和二维码，Windows 客户端从图片识别；地址和控制端口经 UI 单独填写，不改变二维码协议，不直接写客户端配置。 |
| TLS、注册、持久化 | 扫码的证书指纹与客户端持久化结果一致；邀请被消费，客户端自行生成密钥并保留设备凭证；验证服务端配置下发和邀请码被清除。 |
| 双端握手 | Windows 报告 `connected` 与 `hasHandshake=true`，Linux 目标 peer 有真实握手记录；公钥匹配。 |
| SOCKS5 和 HTTP CONNECT | 两种请求都收到受控目标返回的原始负载，来源为 Linux NAT 出口，四项 WireGuard 收发计数均增长；同一目标从 Windows 直连不可达。 |
| DNS | 两种代理均请求专用域名，测试 DNS 服务器实际收到经 Linux NAT 出口转发的 A 查询，域名请求回显也通过。DNS 重定向仅作用于隔离 fixture 的隧道入站，不改 Windows 系统 DNS 或生产配置。 |
| 停机与恢复 | 实际停止 Linux 服务进程后两种代理均无法传递请求；恢复相同服务端身份后，无需重新扫码，沿用设备凭证，确认新的双端握手与两种代理的真实流量再次通过。 |
| 撤销与清理 | 管理 API 撤销设备后 Linux peer 移除、Windows 两个代理监听关闭；实际验证 Windows Wintun 和路由删除，服务端退出后恢复 forwarding 并移除 WireGuard 网卡及 NAT 表。 |
| 凭证边界 | 邀请、二维码、配置、密钥和设备凭证只在隔离临时状态或内存中处理；用固定阶段、布尔量和收发计数作为 CI 证据。这次 E2E 没有 Actions artifacts，公开日志扫描未发现邀请码或私钥格式。 |

首轮 SOCKS5 的计数增量（Linux 收/发，Windows 收/发）为 5336/5352、5352/5336 字节；HTTP CONNECT 为 4888/4996、4996/4888 字节。重启后两个协议分别再次通过，四项增量均为 4888/4996、4996/4888 字节。两种协议在首次验证阶段分别断言回显、出口和流量，不依赖连接状态推测。

## 回归与交付

- [Go CI](https://github.com/SINGING-AKIBA/tunnel/actions/runs/47629736226)：单元/集成、Race、Vet、Linux 实际 WireGuard、Windows/macOS 原生测试、Linux/Windows/macOS 的 amd64/arm64 编译、客户端打包、Web 导出和 Nginx 配置均通过。
- [Windows 原生预检](https://github.com/SINGING-AKIBA/tunnel/actions/runs/47629736224)：Wintun 初始化、地址路由、真实 UDP 握手发起报文以及退出通过。该预检不代替上面的双端握手。
- 回归修复：避开 nftables 保留表名；首次连接保留扫码和地址输入；读取 WireGuard UAPI 的正确握手时间字段；按 Winsock 规定的字节序绑定 Windows IPv4 代理套接字。
- 编译、WSL 冷启动和业务验证分步骤限时。核心扫码/代理验证与后续重启/撤销使用独立时间预算，保留可定位的脱敏阶段和失败结果。
- 不合并 PR。下一步由维护者在实际 Windows 电脑和生产 Linux 服务端另行验证终端安全策略、防火墙、实际公网出口、升级及长时间稳定性。
