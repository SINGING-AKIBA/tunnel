# Tunnel WireGuard VPN 产品架构与迁移契约

状态：架构契约已确认；Linux 服务端/客户端基础、全局网络 backend、应用代理会话编排和备份能力已合并，三平台实机验证和完整 VPN 验收仍未关闭
决策日期：2026-11-07
目标平台：Windows、macOS、Linux
代理模式：全局代理 + 应用代理
数据平面：WireGuard

## 1. 产品方向

Tunnel 从以 v2rayN/VLESS/REALITY 兼容为目标的尝试，转向自有 WireGuard VPN/代理产品。客户端和服务端由 Tunnel 自己管理，客户端不再依赖 v2rayN 或 Xray。

WireGuard 负责成熟的密钥协商、加密和隧道传输。Tunnel 不自研密码学，不实现“兼容 WireGuard 但不兼容 WireGuard”的私有加密协议。

## 2. 仓库现状（dev，2026-11-08）

- 当前主产品是 Go 反向隧道：一个客户端接入监听器、控制连接和按需工作连接。
- WireGuard 控制面已包含 peer 注册、地址池、AllowedIPs、撤销、配额、审计、统计和公钥轮换；Linux backend 已能创建接口、配置网关地址和同步 peer。
- 已有 TCP/UDP/HTTP/HTTPS 端口映射、域名路由、Web 管理面板和桌面模式。
- test/integration/wireguard_test.go 已验证 Linux root 环境下，内核 WireGuard UDP 包可以经现有反向 UDP 隧道传输并完成握手。它不是 Tunnel VPN 服务端或跨平台 TUN 客户端。
- test/integration/wireguard_vpn_backend_test.go 在 CI 的 root Linux 环境中直接创建服务端和客户端内核接口、同步 peer、安装路由并通过 ping 验证 VPN 数据面；本地普通用户环境只执行受保护的跳过路径。
- ClientSession 将 WireGuard 连接、全局网络策略和应用代理按“隧道→策略→代理”顺序启动，并按相反顺序回滚；Registry.Backup 提供原子 0600 控制面状态备份。
- 当前分支新增 Windows Wintun 和 macOS utun 的 wireguard-go 原生数据面 backend，负责加密设备、隧道地址和目标网段路由；默认路由、DNS、Kill Switch 和 macOS Network Extension 分发仍需平台专用实现与实机验收。
- internal/server/vless.go、config.VLESSNode 和相关面板代码主要管理 VLESS 分享链接/订阅；没有形成完整的生产 VPN 控制面。
- internal/reality、internal/reality/tls、tools/reality-acceptance 和 v2rayN 验收文档属于旧 VLESS/REALITY PoC 路线。
- 当前仓库使用 Go 1.27，桌面客户端采用浏览器 UI；Windows/macOS/Linux 交叉编译不等于已经具备三平台 TUN、路由或 DNS 能力。

## 3. 目标架构

### Control plane

Tunnel Server 提供认证管理 API，管理用户、设备、peer 公钥、地址池、AllowedIPs、端点、策略、配额、撤销和审计。设备私钥原则上在客户端生成并保留在客户端；服务端登记公钥。若产品确需服务端代生成密钥，必须作为明确的安全例外单独评审。

### Data plane

WireGuard 承载三层 IP 流量。Linux 服务端负责 peer 隔离、转发、NAT/出口路由、DNS 上游和资源限制。优先复用 Linux 内核 WireGuard；是否同时提供 wireguard-go 用户态后端由 P0 Spike 决定。

### Client plane

Tunnel Client 负责 WireGuard peer 生命周期、TUN 设备、路由、DNS、系统代理、应用代理、网络变化恢复和平台安装/卸载。

```text
Windows / macOS / Linux Tunnel Client
  ├─ Global mode: TUN + routes + DNS + kill switch
  └─ App mode: local SOCKS5/HTTP + app policy/adapters
                   |
             WireGuard tunnel
                   |
Linux Tunnel Server
  ├─ Control API: users / devices / peers / policy
  ├─ WireGuard interface and peer isolation
  ├─ IP forwarding / NAT / DNS / egress policy
  └─ traffic / quota / audit
                   |
               Internet
```

## 4. 两种代理模式的精确定义

### 全局代理

客户端通过 TUN 接管整机流量，按策略将默认 IPv4/IPv6 路由和 DNS 送入 WireGuard。必须定义 MTU、路由冲突、服务端 endpoint 例外路由、DNS 防泄漏、kill switch、断线行为以及退出/崩溃后的网络配置回滚。

如果首期不能安全处理 IPv6 全隧道，必须阻断 IPv6 泄漏或明确禁用并告知，不能静默直连。

### 应用代理

首期统一提供本地 SOCKS5 和 HTTP CONNECT 入口，代理连接的出站必须经 WireGuard。用户可为支持显式代理配置的应用指定本地代理。

“按进程透明代理”不是跨平台通用能力，必须分别评估：
- Windows：WFP/驱动签名/管理员权限。
- macOS：Network Extension、Packet Tunnel / per-app VPN entitlement、签名与 notarization。
- Linux：策略路由、cgroup/eBPF 和本地代理集成。

在平台 Spike 和真实验收完成前，不得宣称三个平台都能透明接管任意应用。UI 必须清晰区分显式代理、系统代理和透明按进程代理。

## 5. 当前平台支持边界

| 能力 | Linux | Windows | macOS |
|---|---|---|---|
| WireGuard 内核/系统数据面 | 已实现并有 privileged CI 测试 | wireguard-go/Wintun backend 已实现，需管理员实机验证 | wireguard-go/utun backend 已实现，需权限/entitlement 实机验证 |
| 全局路由、DNS、Kill Switch backend | Linux backend 已实现，实机泄漏验收待做 | 平台适配未完成 | Network Extension/系统 DNS 适配未完成 |
| SOCKS5/HTTP 显式应用代理 | Linux 接口绑定与会话编排已实现 | 原生隧道已接入，代理接口绑定待实现 | 原生隧道已接入，代理接口绑定待实现 |
| 按进程透明代理 | 仅评估 | 需 WFP/驱动签名方案 | 需 Network Extension entitlement |

因此，当前实现不能宣称三平台 VPN 已发布；Issue #24/#26/#27/#28 的真实设备、权限、安装和网络证据仍是 P6 清理的硬前置。

## 5. 安全与运维基线

- 客户端私钥本地生成并存放于平台密钥库；禁止日志、普通诊断包和普通配置 API 输出私钥。
- peer 的 AllowedIPs 与分配地址绑定；服务端拒绝地址冲突、源地址伪造和越权路由。
- 管理 API 使用认证、授权、速率限制和审计；禁用用户/设备后撤销必须及时生效。
- 明确地址池、设备数、并发连接、带宽、流量配额、DNS 和出口策略。
- 全局模式必须具备幂等网络配置、回滚和 kill switch；客户端崩溃、系统休眠、网络切换、服务端不可达都必须有确定行为。
- 服务端部署文档必须说明 UDP 监听、防火墙、转发、NAT、CAP_NET_ADMIN、/dev/net/tun、systemd 权限和内核模块要求。

## 6. 旧架构处理

- VLESS/v2rayN/REALITY 不再是产品路线。Issue #15 已关闭并由 Epic #23 取代。
- 旧 VLESS/REALITY 源码、配置、UI、订阅、测试、文档和专用 CI 由 Issue #29 在新 WireGuard 路线验收后清理；清理前禁止继续扩展或作为新部署方案。
- 已关闭的旧 Issue/PR 是 GitHub 审计历史，不能通过常规 Issue API 物理删除；保留并标注 superseded，而不是伪称已删除。
- 现有 TCP/UDP/HTTP/HTTPS 反向隧道默认保留，作为独立能力，不与新的 VPN 数据平面混合。任何删除反向隧道功能的决定都需要单独产品确认。

## 7. 分阶段路线与任务卡

| 阶段 | Issue | 交付 |
|---|---:|---|
| Epic | #23 | 产品方向、架构、迁移边界与总体验收 |
| P0 | #24 | WireGuard/TUN/权限/应用代理跨平台 Spike 与 ADR |
| P1 | #25 | Linux 服务端 peer、地址池、管理 API、NAT/DNS 基础 |
| P2 | #26 | Windows/macOS/Linux 客户端核心与 TUN backend |
| P3 | #27 | 全局路由、DNS、IPv6、kill switch 与回滚 |
| P4 | #28 | SOCKS5/HTTP 应用代理及按平台透明分流能力矩阵 |
| P5 | #30 | 用户/设备配额、流量、限速、审计和运营安全 |
| P6 | #29 | 清理旧 VLESS/v2rayN/REALITY 实现与依赖 |

执行顺序以 Issue 依赖和 P0 Spike 结论为准。P0 完成前不大规模改代码。

## 8. 发布验收

- Windows、macOS、Linux 客户端均与 Linux 服务端完成真实 WireGuard 握手和双向 IP 数据传输。
- 全局模式下 IPv4、IPv6、DNS、TCP/UDP 按策略通过服务端出口；断开后路由/DNS 恢复，kill switch 行为符合设置。
- 应用代理模式下，指定应用流量确实从 WireGuard 服务端出口出去，未指定应用按直连策略运行；每个平台透明代理能力单独列出并验收。
- 多用户、多设备隔离；peer 禁用/撤销、密钥轮换、地址冲突和 AllowedIPs 欺骗测试通过。
- 服务端重启、客户端崩溃、休眠唤醒、网络切换、地址池耗尽、DNS 故障和 endpoint 变化均有可重复测试。
- 提供三平台真实测试证据、抓包/路由/DNS 证据、安全测试和 RTT/吞吐/CPU/内存基线。
- CI、race、vet 和跨平台构建是必要工程门槛，不替代产品端到端验收。

## 9. 未决事项（必须在 P0 关闭）

- wireguard-go 用户态与 Linux kernel WireGuard 的最终组合。
- Windows Wintun、macOS utun 或 Network Extension 的生产分发方案。
- macOS per-app VPN entitlement 是否纳入首期；没有 entitlement 时的显式代理边界。
- Windows per-process WFP 方案与驱动签名/安装要求。
- Linux per-process 策略路由方案。
- DNS 方案、IPv6 默认策略、NAT 实现、MTU 自动发现与 kill switch 规则。
- 设备密钥注册/轮换、设备恢复和账号找回流程。
