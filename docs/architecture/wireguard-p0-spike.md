# WireGuard P0 平台与数据面 Spike 记录

状态：P0 初步决策，等待 Windows/macOS 实机复测后关闭
对应任务：Issue #24
日期：2026-11-07

## 结论

1. **服务端首选 Linux 内核 WireGuard**。服务端只负责配置接口、peer、路由、转发、NAT 和观测；不重新实现 WireGuard 握手和密码学。wireguard-go 作为没有可用内核实现的明确后端，不作为 Linux 默认路径。
2. **客户端采用平台原生受支持的 WireGuard 实现，通过 Tunnel 适配层管理生命周期**：
   - Linux：优先内核 WireGuard；无内核能力时评估 wireguard-go 用户态后端。
   - Windows：使用官方 WireGuardNT/Wintun 组合；安装、驱动签名和管理员权限必须进入安装器验收。
   - macOS：使用 Network Extension 的 Packet Tunnel Provider/utun 路径；普通 Go 进程不能被视为生产 TUN 方案，必须有 entitlement、签名和 notarization 验证。
3. **首期应用代理统一从显式本地 SOCKS5/HTTP CONNECT 开始**。代理连接的出站必须绑定到 WireGuard 路由；未选择的应用按明确的直连策略运行。按进程透明代理不作为三平台共同能力，分别进入后续任务和验收。
4. **全局模式先建立安全的 IPv4 路径**。IPv6 在实现完整隧道、DNS 和 kill switch 前必须阻断或明确禁用，不能静默直连。
5. **现有反向 TCP/UDP/HTTP/HTTPS 隧道保持独立**。当前 test/integration/wireguard_test.go 证明的是 WireGuard UDP 数据包可以通过旧反向 UDP 映射传输，不证明 Tunnel 已具备 VPN 服务端、TUN、路由或 DNS 能力。

## 组件比较

| 组件 | P0 判断 | 采用边界 |
|---|---|---|
| Linux kernel WireGuard | 首选 | Linux 服务端和具备内核能力的 Linux 客户端；需要内核模块、权限和 UDP 防火墙 |
| wireguard-go | 完整的 Go 用户态实现，但应作为后备 | Linux 无内核能力时再验证；不能据此推断 Windows/macOS 生产支持 |
| Wintun / WireGuardNT | Windows 官方实现路径 | 需要安装签名驱动、管理员权限和升级/卸载回滚 |
| macOS Network Extension | 生产 TUN 入口 | 需要 Apple entitlement、签名、notarization；实机验证前不承诺可分发 |
| wg/wg-quick | 配置与实验工具 | 只用于 Spike/诊断，不从服务端 API 直接拼接不受信任的 shell 参数 |

## 平台能力矩阵

| 平台 | 全局 TUN | 显式 SOCKS5/HTTP | 透明按进程 | 权限与分发约束 | P0 状态 |
|---|---|---|---|---|---|
| Linux | 内核 WireGuard + TUN/路由可行 | 可行 | cgroup/eBPF/策略路由需单独设计 | root 或 CAP_NET_ADMIN、/dev/net/tun、转发/NAT、防火墙 | 可在 Linux CI/主机复测 |
| Windows | WireGuardNT/Wintun 可行性高 | 可行 | WFP/驱动签名方案待定 | 管理员权限、签名驱动、安装器和服务生命周期 | 必须 Windows 实机 |
| macOS | Network Extension Packet Tunnel/utun 可行性高 | 可行 | per-app VPN 受 entitlement/MDM 约束 | Network Extension entitlement、签名、notarization | 必须 macOS 实机和 Apple 配置 |

“可行”只表示底层官方能力存在；不等于 Tunnel 当前代码已经实现。

## P0 验证命令

### Linux

在隔离测试主机执行：

    go run ./tools/wireguard-spike
    sudo go run ./tools/wireguard-spike -strict
    sudo env TUNNEL_REQUIRE_WIREGUARD=1 go test ./test/integration -run '^TestWireGuardHandshakeThroughUDPTunnel$' -count=1 -v

另外记录：

- wg show 的 peer、latest handshake、收发字节；
- ip -d link show、ip -4 route、ip -6 route；
- 转发、NAT、防火墙规则和 DNS 上游；
- 隧道断开后的路由/DNS 回滚。

现有集成测试通过旧反向 UDP 隧道传输 WireGuard 包，只能作为兼容性回归，不得作为 VPN 产品验收证据。

### Windows

在安装了官方签名 WireGuard/Wintun 的 Windows 实机执行：

    go run .\tools\wireguard-spike
    go run .\tools\wireguard-spike -strict

记录驱动版本、服务权限、TUN 创建/删除、睡眠唤醒、网络切换、卸载后的路由恢复，以及显式代理出口地址。透明按进程方案另行记录 WFP/驱动签名结论。

### macOS

在已配置 Network Extension entitlement 的 macOS 实机执行：

    go run ./tools/wireguard-spike
    go run ./tools/wireguard-spike -strict

记录 Packet Tunnel Provider 启停、utun 接口、DNS/路由回滚、签名/notarization、系统升级和无 entitlement 时的明确错误。per-app VPN 只能在满足 Apple 配置要求的设备上单独验收。

## 未关闭的阻塞项

- Windows 实机上的 WireGuardNT/Wintun 安装、签名、服务和崩溃清理；
- macOS 实机上的 Network Extension entitlement、签名、notarization 和 per-app 限制；
- Linux 服务端是 netlink 控制还是受限 helper；不能在 P1 用任意 shell 拼接代替安全控制面；
- IPv6、DNS、MTU、kill switch 和 endpoint 例外路由的统一状态机；
- 三平台真实握手、双向 IP、全局模式和应用代理抓包证据。

## 参考资料

- WireGuard 官方仓库与实现列表：https://www.wireguard.com/repositories/
- WireGuard 跨平台用户态接口：https://www.wireguard.com/xplatform/
- wireguard-tools/wg-quick 手册：https://git.zx2c4.com/wireguard-tools/about/src/man/wg-quick.8
- Apple Packet Tunnel Provider：https://developer.apple.com/documentation/networkextension/packet-tunnel-provider
- Apple per-app VPN 与 appRules：https://developer.apple.com/documentation/networkextension/netunnelprovidermanager
- Wintun 官方仓库入口：https://git.zx2c4.com/wintun/about/
