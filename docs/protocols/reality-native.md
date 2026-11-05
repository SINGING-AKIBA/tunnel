# Tunnel 原生 REALITY 技术验证

## 当前结论

Tunnel 当前的 VLESS 功能只负责旧节点分享链接与订阅生成，没有原生 VLESS 入站或 REALITY 握手。

当前 v2rayN 发行版 7.25.6 的发布说明引用 Xray-core v26.10.10。Xray-core v26.9.8 起，REALITY 服务端要求 ClientHello 提供 `X25519MLKEM768` key share。仅实现普通 X25519 的服务端无法满足当前客户端兼容要求。

Go 1.27 的标准 `crypto/tls` 已支持 `X25519MLKEM768`，且标准库提供 `crypto/ecdh`、`crypto/hkdf`、`crypto/aes` 和 `crypto/cipher`。因此先验证标准库方案，避免直接引入 XTLS/REALITY fork 或第三方运行时依赖。

## REALITY 握手路径

1. TCP listener 有界预读 TLS record，组装完整 ClientHello handshake message。
2. 解析 legacy version、32 字节 ClientHello random、32 字节 Session ID、SNI、supported_versions 和 key_share。
3. 对 AuthKey 选择与 Xray 客户端一致：优先使用独立 X25519 key share；如果没有独立 share，则取 X25519MLKEM768 key share 最后 32 字节作为 X25519 公钥。ML-KEM 公钥部分由 Go TLS 1.27 在后续 TLS key schedule 中处理。
4. 使用服务端 X25519 私钥计算 ECDH，再用 HKDF-SHA256（salt 为 ClientHello random 前 20 字节，info 为 `REALITY`）派生 AuthKey。
5. Session ID 的 32 字节密文使用 AES-256-GCM 解密。nonce 是 random 后 12 字节；AAD 是原始 ClientHello handshake message 的副本，其中 Session ID 字段必须先清零。明文 16 字节依次包含客户端版本 4 字节、Unix 时间戳 4 字节、Short ID 8 字节。
6. 校验 SNI、Short ID 和时间差。
7. 生成临时 Ed25519 证书：证书 DER 的签名字段替换为 HMAC-SHA512(AuthKey, Ed25519 公钥)；TLS CertificateVerify 仍由 Ed25519 私钥正常完成。
8. 将原始 ClientHello 原样回放给 Go 1.27 `tls.Server`。标准 TLS 负责 TLS 1.3 握手和 X25519MLKEM768 hybrid key exchange。
9. 认证失败时，外层 listener 只能把预读连接转发到管理员配置的固定 fallback target；不得使用访客提供的地址。

## 当前 PoC 的边界

- 仅实现 ClientHello 预读/解析、REALITY AuthKey 验证、临时证书生成和标准 TLS 1.3 服务端握手。
- 不包含生产 VLESS listener、UUID 用户管理、VLESS 请求解析、TCP 出站、fallback listener、面板配置或订阅接入。
- 尚未通过真实 Windows v2rayN 验收；必须用 Xray 客户端互操作测试和用户提供的 v2rayN Windows 实测记录完成 Gate 0。
- 不支持 ML-DSA-65 证书扩展，不宣称完整后量子安全。
- 首期不支持 Vision Flow、UDP/XUDP、Mux、QUIC、WebSocket、gRPC 或 XHTTP。

## Go 工具链与依赖

- 最低 Go 版本：1.27。
- Tunnel 服务端仍不依赖 Xray-core 或独立 REALITY runtime library。
- 加密原语全部调用 Go 标准库；不手写 X25519、HKDF、AES-GCM。
- 若标准 `crypto/tls` 方案不能通过真实 Xray/v2rayN 互操作，才重新评估维护最小 TLS fork。移植代码时必须保留上游许可证、版权和来源记录。

## 验收记录

| 检查项 | 状态 |
|---|---|
| 原始 ClientHello 有界预读与分片处理 | PoC 实现中 |
| X25519 / X25519MLKEM768 AuthKey share 选择 | PoC 实现中 |
| Session ID AEAD、SNI、Short ID、时间差校验 | PoC 实现中 |
| REALITY HMAC 临时 Ed25519 证书 | PoC 实现中 |
| Go 1.27 标准 TLS 1.3 / hybrid key exchange | 待 CI 与互操作验证 |
| Xray-core 客户端互操作 | 待 CI 运行 |
| Windows v2rayN 实测 | 待真实客户端验收 |
