# Tunnel 原生 REALITY 技术验证

## 技术结论

Go 1.27 标准 `crypto/tls` 可以处理 TLS 1.3 和 X25519MLKEM768，但其公开服务端 API 会严格按照 ClientHello 的 `signature_algorithms` 选择 CertificateVerify 算法。当前 v2rayN/Xray 的 Chrome 指纹不会声明 Ed25519，而 REALITY 服务端必须使用 Ed25519 临时证书，因此仅靠标准 `tls.Server` / `GetCertificate` 无法完成互操作。

Tunnel 已转向维护内部 TLS 1.3 fork：从 XTLS/REALITY 固定 commit 移植必要的 TLS 服务端代码，保留 Go 标准密码学实现和上游许可/来源记录。Tunnel 不导入 `github.com/xtls/reality`，也不将 Xray-core 或独立 REALITY 模块作为服务端运行时依赖。维护策略见 `internal/reality/tls/UPSTREAM.md`。

## REALITY 握手路径

1. 内部 TLS 层有界读取 TLS records，并解析完整 ClientHello；不把客户端提供的目标地址用于拨号。
2. 校验 TLS 1.3、允许的 SNI，以及 key_share 结构。
3. AuthKey 选择规则与 Xray 一致：优先使用独立 X25519 share；只有 hybrid share 时，使用 X25519MLKEM768 share 尾部的 32 字节 X25519 公钥。
4. 用服务端 X25519 私钥执行 ECDH，再以 ClientHello random 前 20 字节为 HKDF-SHA256 salt、`REALITY` 为 info 派生 AuthKey。
5. 用 AES-256-GCM 解密 32 字节 Session ID，AAD 为清零 Session ID 字段后的原始 ClientHello；校验客户端时间和 Short ID。
6. TLS fork 生成 Ed25519 临时证书，并用 HMAC-SHA512(AuthKey, Ed25519 公钥)替换证书签名字段；TLS CertificateVerify 由 Ed25519 私钥完成。
7. TLS fork 使用固定管理员配置的 fallback target 获取兼容的 TLS ServerHello/握手记录，并完成 TLS 1.3 握手。当前实现不主动探测或伪造目标站点的 post-handshake record 长度；指纹缓存缺失不会阻塞握手。PoC 暂时关闭 TLS session tickets，避免引入非必要的会话恢复分支。
8. 认证失败时，原始连接只转发到固定 fallback target；上传/下载限速和 fallback deadline 由服务端配置控制。

## Key Share 兼容范围

- 当前 Xray/v2rayN：支持 X25519MLKEM768 hybrid share。
- 兼容路径：也接受独立 X25519 share。
- 同时存在两种 share 时，REALITY AuthKey 优先使用独立 X25519；TLS key exchange 仍按目标 ServerHello 选择的 group 处理。
- 首期不宣称 ML-DSA-65 证书扩展或完整后量子安全。

## 当前 PoC 边界

- 已实现内部 TLS/REALITY 服务端适配、SNI/Short ID/时间校验、固定 fallback target、X25519 与 hybrid key share 选择。
- Xray 26.10.31 仅作为 CI 外部互操作客户端；Tunnel 服务端构建不依赖 Xray 二进制。
- 当前 Xray + VLESS TCP 测试使用本地 TLS fallback target 和本地 TCP echo 目标；另有普通 TLS 客户端验证无效 REALITY 元数据只进入固定 fallback。
- 尚未完成生产 VLESS listener、独立用户存储/UUID 管理、TCP 出站策略、监听器生命周期、面板配置、旧节点兼容、订阅生成和资源上限的完整集成。
- Windows v2rayN 真实验收仍是 Gate 0 的产品验收条件；CI 通过不等于 Windows 客户端验收通过。
- 首期不支持 Vision Flow、UDP/XUDP、Mux、QUIC、WebSocket、gRPC 或 XHTTP。

## 工具链与依赖

- 最低 Go 版本：1.27。
- 内部 TLS fork 的第三方依赖仅用于通用 TLS 辅助功能：`golang.org/x/crypto`、`golang.org/x/sys`、`github.com/juju/ratelimit`。
- 不依赖 Xray-core、Xray 二进制、`github.com/xtls/reality` 或 uTLS。
- Xray 互操作测试通过 `TUNNEL_XRAY_BIN` 显式启用，外部客户端不会进入 Tunnel 服务端运行时。

## 验收记录

| 检查项 | 状态 |
|---|---|
| 内部 TLS fork 来源、许可证和更新策略 | 已记录，待审查 |
| ClientHello 解析与 REALITY 认证 | Xray 26.10.31 CI 已通过 |
| hybrid / standalone X25519 share 选择 | 单元测试与 Xray hybrid 握手 CI 已通过 |
| 固定 fallback target 与 deadline | 已接入 PoC，普通 TLS fallback 回归测试已覆盖 |
| Xray 26.10.31 → REALITY → VLESS TCP → echo | CI 已通过 |
| Windows v2rayN 7.25.6 实测 | 待真实客户端验收 |


## Windows v2rayN Gate 0 实机验收

可运行的本机/远程验收程序与步骤见 [reality-v2rayn-acceptance.md](reality-v2rayn-acceptance.md)。该程序只把一个固定测试域名映射到本机 echo 服务，不提供任意目标代理；它用于完成真实 v2rayN 兼容性 Gate，不是生产 listener。
