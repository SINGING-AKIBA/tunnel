# v2rayN / Xray TCP 代理穿透

## 支持边界

Tunnel 是透明 TCP/UDP 端口映射工具，不实现 VLESS、VMess、Trojan 或 Shadowsocks 协议栈。第一阶段通过通用 TCP 隧道承载代理服务端的 TCP 入站；认证、加密、路由和代理协议解析仍由 Xray、sing-box 或其他代理服务端负责。

TLS 与 REALITY 字节流会原样转发。Tunnel 不持有 UUID、密码、REALITY private key/public key、short ID，也不终止 TLS。

## 拓扑

```text
Windows v2rayN
    |
    | TCP -> 公网地址:远端映射端口
    v
Tunnel Server（公网）
    |
    | Tunnel 控制连接 + 按需 TCP 工作连接
    v
Tunnel Client（与代理服务端同机或网络可达）
    |
    | TCP -> 127.0.0.1:代理入站端口
    v
Xray / sing-box inbound
```

建议代理服务端只监听 `127.0.0.1` 或受控内网地址，由 Tunnel Client 连接；不要为了穿透而把代理入站额外暴露在公网。

## 面板模板

| 模板 | 传输 | 建议内网端口 | 说明 |
| --- | --- | ---: | --- |
| V2RayN · VLESS + REALITY (TCP) | TCP | 443 | REALITY 由代理服务端处理 |
| V2RayN · VMess (TCP) | TCP | 10086 | VMess TCP 入站 |
| V2RayN · Trojan (TCP/TLS) | TCP | 443 | TLS 由代理服务端处理 |
| V2RayN · Shadowsocks (TCP) | TCP | 8388 | 此模板只映射 TCP |
| 代理入口 · SOCKS5 (TCP) | TCP | 1080 | 透传 SOCKS5 服务端入口 |
| 代理入口 · HTTP Proxy (TCP) | TCP | 8080 | 透传 HTTP 正向代理入口 |

模板端口只是常见建议值，选中后仍可修改。VLESS 与 Trojan 默认端口都可能是 443，不能在同一 IP/端口上重复监听；按实际代理服务端配置选择不同端口。

## 配置步骤

1. 在运行 Xray / sing-box 的内网主机上启动 Tunnel Client。
2. 打开客户端面板，新增端口映射，选择与代理服务端入站匹配的模板。
3. 将内网地址设置为代理服务实际监听地址（同机部署通常为 `127.0.0.1`），内网端口填写 Xray / sing-box inbound 的监听端口。
4. 远端端口建议手动指定为固定端口，并确认该端口在服务端 `allowPorts` 范围内且没有被占用。若使用自动分配，必须从面板读取最终分配端口。
5. 在公网 Tunnel Server 所在主机和云防火墙中放行该远端 TCP 端口。
6. 在 v2rayN 节点配置中，将服务器地址改为 Tunnel Server 的公网 IP/域名，将端口改为 Tunnel 远端端口。UUID、密码、加密方式、flow、SNI、REALITY public key、short ID 等参数保持与代理服务端配置一致。

## 协议注意事项

- **VLESS + REALITY**：选择 TCP 入站；Tunnel 只透传 TCP。v2rayN 中的 server address/port 指向 Tunnel 公网入口，REALITY 的 serverName、publicKey、shortID 等仍使用 Xray 原始配置。
- **VMess / Trojan / Shadowsocks**：仅保证相应 TCP 入站的透明转发；实际加密、认证与传输参数由代理服务端决定。
- **SOCKS5 / HTTP Proxy**：这些模板是服务端代理入口的 TCP 透传，不会让 Tunnel 自身变成 SOCKS5 或 HTTP 代理服务器。
- **UDP 与 QUIC**：当前 Tunnel 的 UDP 访客数据报通过 TCP 工作连接封帧传输。它可以保持数据报边界，但底层 TCP 丢包重传会产生队头阻塞；本阶段不将 Hysteria2、TUIC 等 QUIC/UDP 节点标记为高速或完整支持。需要低延迟 UDP/QUIC 时，等待原生 UDP 工作通道及端到端验证。
- TCP 型代理节点是否能代理 UDP 应用流量，还取决于 v2rayN 与代理服务端是否将 UDP 请求封装在该 TCP 代理连接中；不能由 Tunnel 的 TCP 端口映射单独保证。

## 验收与限制

自动化集成测试验证 TLS 客户端与内网 TLS 服务端能够经 TCP 隧道完成端到端握手和双向加密数据传输，证明 Tunnel 不需要终止 TLS。

这项测试不是 Windows v2rayN + Xray REALITY 的真实客户端验收。发布前仍需使用实际 v2rayN 与代理服务端验证 VLESS + REALITY、VMess、Trojan、Shadowsocks TCP 的连接、长连接、重连和并发，并记录直连与经 Tunnel 的 RTT、吞吐、CPU、内存数据。未完成真实客户端验收前，不应宣传为已经完整认证兼容 v2rayN。
