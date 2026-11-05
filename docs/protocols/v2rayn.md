# v2rayN / Xray TCP 代理穿透

## 支持边界

Tunnel 是透明 TCP/UDP 端口映射工具，不实现 VLESS、VMess、Trojan 或 Shadowsocks 协议栈。通用 TCP 隧道承载代理服务端的 TCP 入站；认证、加密、路由和代理协议解析仍由 Xray、sing-box 或其他代理服务端负责。

VLESS + REALITY 订阅管理只负责保存节点分享所需的 UUID、REALITY public key 等参数并生成 v2rayN 分享链接，不实现代理协议，也不接触 REALITY private key。节点凭据保存在服务端配置文件（权限 0600），不会通过 Tunnel 客户端控制连接传输。TLS 与 REALITY 字节流仍由 Tunnel 原样透传，不终止 TLS。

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

## VLESS + REALITY 节点与 v2rayN 订阅

1. 在客户端面板新增 **V2RayN · VLESS + REALITY (TCP)** 映射，建议设置固定远端 TCP 端口（不要使用自动分配端口），并保持客户端在线。
2. 确认服务端 `allowPorts` 和防火墙已放行该远端 TCP 端口。
3. 打开服务端管理面板的 **VLESS 订阅** 页面，选择对应的在线 VLESS 隧道，填写公网地址、UUID、REALITY SNI、Public Key、Short ID、Flow 和 Fingerprint。如果端口下拉框为空，说明当前没有可关联的在线固定端口隧道；先启动客户端隧道并刷新页面。
4. 保存后会自动生成订阅 URL。将 URL 添加到 v2rayN 的订阅分组并更新，即可导入启用的 VLESS 节点；也可以复制单节点 `vless://` 分享链接。
5. 删除最后一个节点会撤销订阅令牌；点击“轮换订阅令牌”会立即使旧订阅 URL 失效。

订阅端点为 `GET /sub/vless/{token}`，返回标准 Base64 编码的换行分隔 VLESS 分享链接。订阅令牌使用 256-bit 随机值，订阅响应设置 `Cache-Control: no-store`。**订阅 URL 等同于访问凭据**，请仅通过 HTTPS 反向代理公开服务端面板，并避免把链接发给不可信的人。

服务端面板默认只监听 `127.0.0.1:7500`。可将 `deploy/nginx-tunnel-dashboard.conf` 复制到 Nginx 的 `http` 配置目录，按实际域名和证书修改后加载。该示例默认使用 `8444/tcp`，避免与 Tunnel 的 `443/tcp` HTTPS stream 入口冲突；因此请从 `https://panel.example.com:8444` 登录并复制订阅 URL。Nginx 必须转发原始 `Host`（包括非标准端口）和 `X-Forwarded-Proto`，服务端才能生成可由外部 v2rayN 访问的 HTTPS 订阅地址，并为登录 Cookie 设置 `Secure`。订阅路径单独关闭 Nginx access log，避免将 bearer token 记录到访问日志。不要直接把面板的 7500 端口暴露到公网。

VLESS 节点 UUID 与 REALITY 参数保存在服务端 `server.json`（配置文件原子写入权限为 0600）。通用 `/api/config` 不返回节点凭据；节点管理 API 需要服务端面板登录。订阅节点仅允许关联当前在线、使用 VLESS + REALITY TCP 模板且配置固定远端端口的隧道。

## 协议注意事项

- **VLESS + REALITY**：选择 TCP 入站；Tunnel 只透传 TCP。v2rayN 中的 server address/port 指向 Tunnel 公网入口，REALITY 的 serverName、publicKey、shortID 等仍使用 Xray 原始配置。
- **VMess / Trojan / Shadowsocks**：仅保证相应 TCP 入站的透明转发；实际加密、认证与传输参数由代理服务端决定。
- **SOCKS5 / HTTP Proxy**：这些模板是服务端代理入口的 TCP 透传，不会让 Tunnel 自身变成 SOCKS5 或 HTTP 代理服务器。
- **UDP 与 QUIC**：当前 Tunnel 的 UDP 访客数据报通过 TCP 工作连接封帧传输。它可以保持数据报边界，但底层 TCP 丢包重传会产生队头阻塞；本阶段不将 Hysteria2、TUIC 等 QUIC/UDP 节点标记为高速或完整支持。需要低延迟 UDP/QUIC 时，等待原生 UDP 工作通道及端到端验证。
- TCP 型代理节点是否能代理 UDP 应用流量，还取决于 v2rayN 与代理服务端是否将 UDP 请求封装在该 TCP 代理连接中；不能由 Tunnel 的 TCP 端口映射单独保证。

## 验收与限制

自动化集成测试验证 TLS 客户端与内网 TLS 服务端能够经 TCP 隧道完成端到端握手和双向加密数据传输，证明 Tunnel 不需要终止 TLS。

这项测试不是 Windows v2rayN + Xray REALITY 的真实客户端验收。发布前仍需使用实际 v2rayN 与代理服务端验证 VLESS + REALITY、VMess、Trojan、Shadowsocks TCP 的连接、长连接、重连和并发，并记录直连与经 Tunnel 的 RTT、吞吐、CPU、内存数据。未完成真实客户端验收前，不应宣传为已经完整认证兼容 v2rayN。
