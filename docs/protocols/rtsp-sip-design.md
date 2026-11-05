# RTSP/RTP 与 SIP 动态媒体端口支持调研

> 状态：设计结论  
> 范围：Issue #13  
> 结论：Tunnel 的通用 TCP/UDP 传输可以承载部分控制/媒体连接，但不能仅映射固定控制端口就宣称完整支持 RTSP 或 SIP。首版不建议在 Tunnel 核心内实现通用 SIP/RTSP ALG。

## 1. 协议组成与流量路径

### RTSP

- RTSP 控制连接通常使用 TCP 554。
- RTP/RTCP 媒体流可能通过独立 UDP 端口传输，端口由 SETUP 协商。
- RTSP interleaved 模式把 RTP/RTCP 帧复用在同一条 RTSP TCP 连接内，可直接由普通 TCP 隧道承载。
- RTP/RTCP over UDP 需要双向媒体端口可达；仅映射 TCP 554 只能建立控制连接，不能证明音视频可用。

### SIP

- SIP 信令常用 UDP/TCP 5060，SIP over TLS 常用 TCP 5061。
- SDP 描述媒体地址、端口、传输协议及媒体格式；RTP/RTCP 通常使用动态 UDP 端口。
- NAT 场景通常需要修改 SDP 中的地址/端口，或通过媒体代理中继 RTP/RTCP。
- SIP-TLS 的信令内容对 Tunnel 不透明，不能在不终止 TLS 的情况下安全改写 SDP。
- SRTP 媒体负载加密并不消除媒体路由/NAT 可达性问题。

## 2. 支持矩阵

| 场景 | 仅通用 TCP/UDP 隧道 | 额外要求 | 建议状态 |
|---|---|---|---|
| RTSP 控制 TCP 554 | 可以建立控制连接 | 仍需确认媒体模式 | 可承载，不等于完整支持 |
| RTSP interleaved RTP/RTCP | 可以 | 单连接双向 TCP 透传 | 推荐优先验证 |
| RTSP + UDP RTP/RTCP | 不完整 | 动态端口范围、端口关联、媒体地址处理或 RTP 代理 | 暂不原生支持 |
| SIP UDP/TCP 信令 | 可以承载信令 | SIP 注册/事务需端到端验证 | 可承载，不等于媒体可用 |
| SIP-TLS | 可以透传 TCP | Tunnel 不解析/修改加密 SDP | 仅透明承载 |
| SIP + RTP/RTCP UDP | 不完整 | SDP 地址/端口改写或媒体中继 | 暂不原生支持 |
| SIP + SRTP | 仅能透传密文数据 | 仍需要媒体端口和 NAT 方案 | 暂不原生支持 |

## 3. 可选实现方案

### 方案 A：静态 UDP 端口范围映射

为媒体服务器配置固定 RTP/RTCP UDP 端口范围，并在 Tunnel 中逐端口创建 UDP 隧道。

优点：
- 不需要解析 SIP/RTSP 消息。
- 对 SIP-TLS、RTSPS 等加密控制面没有额外干预。
- 可复用 Tunnel 已有 UDP 传输。

限制：
- 需要在媒体服务端固定端口范围。
- SDP 中公布的媒体地址必须是公网可达地址。
- 每个端口需要明确映射，动态协商的端口不能超出映射范围。
- 多租户端口范围必须互不冲突；不能把同一个公网 UDP 端口分配给不同客户端。
- 若媒体端口随机或动态变化，静态映射无法保证成功。

适合：可固定 RTP 端口范围的单机媒体服务或受控部署。

### 方案 B：Tunnel 内置协议感知适配器

解析 RTSP SETUP/Transport 与 SIP/SDP，动态分配媒体端口并改写媒体地址/端口。

必须解决：
- RTSP TCP 分段、粘包、Content-Length、请求/响应关联及重传。
- SIP UDP/TCP 事务、分片、压缩、多个 SDP offer/answer 与 re-INVITE。
- SIP-TLS/RTSPS 无法在纯透传模式解析控制面。
- RTP/RTCP 端口对、IPv4/IPv6、ICE/STUN/TURN、SRTP。
- 端口池耗尽、会话隔离、超时回收和异常断线清理。

风险和维护成本都很高，不适合直接塞入通用转发路径。若选择此方案，必须作为独立 adapter 插件，不得让普通 TCP/UDP 代理依赖 SIP/RTSP 解析。

### 方案 C：配合成熟 SIP/RTP 代理（推荐）

Tunnel 负责把 SIP 信令或代理服务本身的端口安全穿透；媒体代理负责 SIP/SDP 与 RTP/RTCP 的 NAT 穿越和媒体中继。

可评估：
- SIP Proxy：Kamailio 或 OpenSIPS。
- RTP Engine：rtpengine 或 RTPProxy。
- RTSP 场景：媒体服务器自带的 RTP relay/固定媒体端口配置。

优点：
- 复用成熟协议栈，避免自研复杂 SIP 状态机。
- 媒体代理能正确处理 SDP、RTP/RTCP 与 NAT。
- Tunnel 保持通用传输层职责清晰。

限制：
- 需要额外部署组件和开放媒体端口范围。
- 组件配置、证书、媒体资源和故障排查由部署方管理。

## 4. 安全与资源边界

- 媒体端口必须纳入服务端 allowPorts 与端口占用登记。
- 对每个客户端设置媒体端口配额、会话数量上限和空闲超时。
- 控制会话与媒体会话必须建立不可猜测的关联标识，禁止跨客户端串流。
- 对外公布的媒体地址不能使用 127.0.0.1、RFC1918 内网地址或未经验证的客户端输入。
- 未经显式配置不得自动改写加密控制流量。
- UDP 最大负载、IPv4/IPv6 行为、MTU 与分片风险必须文档化。
- 媒体端口不得因会话异常而长期占用；关闭隧道/客户端时应回收所有关联端口。

## 5. 验收测试建议

### RTSP
- 使用支持 RTSP interleaved 的客户端和测试媒体源，验证 OPTIONS、DESCRIBE、SETUP、PLAY、TEARDOWN。
- 分别测试 interleaved TCP 与 RTP/RTCP UDP。
- 不能只检查 TCP 554 可连接；必须验证视频/音频数据持续到达。
- 覆盖多个并发会话、超时、重连和媒体端口耗尽。

### SIP
- 使用 SIPp 或等价工具验证 REGISTER、INVITE、ACK、BYE、re-INVITE。
- 使用真实/模拟 RTP 端点验证双向音频媒体。
- 覆盖 UDP/TCP 信令、SIP-TLS 透传、SDP IPv4/IPv6、多个并发呼叫。
- 检查 SDP 不泄露内网地址，RTP/RTCP 双向可达，结束呼叫后端口回收。
- 对 SRTP 场景验证密文不被 Tunnel 改写。

## 6. 决策与后续

1. 先验证 RTSP interleaved TCP 能否通过现有 TCP 隧道稳定运行，可作为通用 TCP 承载能力测试，不增加专用协议类型。
2. SIP 信令本身可通过 TCP/UDP 模板承载，但产品文档必须明确“信令可达不代表媒体可达”。
3. 对需要公网 NAT 穿越的生产级 SIP/RTP，优先采用 Kamailio/OpenSIPS + rtpengine/RTPProxy 等成熟组件，Tunnel 负责穿透组件的控制与媒体端口。
4. 若用户确实需要 Tunnel 原生媒体端口池，再单独建立实现 Issue，先定义固定端口池、关联模型和资源上限；不在本调研任务中实现不完整的 SIP ALG。

## 7. 参考规范

- RFC 3261 — SIP: Session Initiation Protocol
- RFC 4566 — SDP: Session Description Protocol
- RFC 3550 — RTP: A Transport Protocol for Real-Time Applications
- RFC 7826 — Real-Time Streaming Protocol Version 2.0
- RFC 5761 — Multiplexing RTP Data and Control Packets on a Single Port
- RFC 8445 — Interactive Connectivity Establishment (ICE)
