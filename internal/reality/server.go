package reality

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"time"
)

// Config 是原生 REALITY 入站的认证配置。
type Config struct {
	PrivateKey  *ecdh.PrivateKey
	ServerNames map[string]struct{}
	ShortIDs    map[[8]byte]struct{}
	MaxTimeDiff time.Duration
}

// AuthInfo 是已通过 REALITY 认证的客户端元数据。
type AuthInfo struct {
	ClientVersion  [4]byte
	ClientTime     time.Time
	ShortID        [8]byte
	ServerName     string
	HybridKeyShare bool
}

// Validate 检查 REALITY 入站配置，避免监听器启动后才发现密钥或白名单无效。
func (c Config) Validate() error {
	if c.PrivateKey == nil || c.PrivateKey.Curve() != ecdh.X25519() {
		return fmt.Errorf("REALITY 私钥必须是 X25519 密钥")
	}
	if _, err := ecdh.X25519().NewPrivateKey(c.PrivateKey.Bytes()); err != nil {
		return fmt.Errorf("REALITY 私钥不是有效的 X25519 密钥: %w", err)
	}
	if len(c.ServerNames) == 0 {
		return fmt.Errorf("REALITY 至少需要一个允许的 SNI")
	}
	if len(c.ShortIDs) == 0 {
		return fmt.Errorf("REALITY 至少需要一个 Short ID")
	}
	if c.MaxTimeDiff < 0 {
		return fmt.Errorf("REALITY 最大时间差不能为负数")
	}
	return nil
}

// Accept 验证 REALITY ClientHello 并建立标准库 TLS 1.3 连接。
// 当 ClientHello 格式或 REALITY 认证失败时，fallbackConn 包含完整预读数据，
// 调用方可以把它原样转发到管理员配置的固定 fallback target。
// TLS 握手开始后发生的错误不会返回 fallbackConn，调用方应关闭连接。
func Accept(ctx context.Context, conn net.Conn, config Config) (*tls.Conn, AuthInfo, net.Conn, error) {
	if conn == nil {
		return nil, AuthInfo{}, nil, fmt.Errorf("REALITY 连接不能为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := config.Validate(); err != nil {
		return nil, AuthInfo{}, nil, err
	}

	hello, replay, err := readClientHello(conn)
	if err != nil {
		return nil, AuthInfo{}, replay, err
	}
	authKey, info, err := authenticate(hello, config, time.Now())
	if err != nil {
		return nil, AuthInfo{}, replay, err
	}

	certificate, err := newRealityCertificate(authKey)
	if err != nil {
		return nil, AuthInfo{}, nil, fmt.Errorf("生成 REALITY 临时证书失败: %w", err)
	}
	tlsConfig := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		SessionTicketsDisabled: true,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certificate, nil
		},
	}
	tlsConn := tls.Server(replay, tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, info, nil, fmt.Errorf("REALITY TLS 1.3 握手失败: %w", err)
	}
	return tlsConn, info, nil, nil
}

func authenticate(hello *ClientHello, config Config, now time.Time) ([]byte, AuthInfo, error) {
	if _, ok := config.ServerNames[hello.ServerName]; !ok {
		return nil, AuthInfo{}, fmt.Errorf("REALITY SNI 不在允许列表中")
	}
	peerKey, err := ecdh.X25519().NewPublicKey(hello.AuthKeyShare)
	if err != nil {
		return nil, AuthInfo{}, fmt.Errorf("REALITY X25519 公钥无效: %w", err)
	}
	sharedKey, err := config.PrivateKey.ECDH(peerKey)
	if err != nil {
		return nil, AuthInfo{}, fmt.Errorf("REALITY X25519 ECDH 失败: %w", err)
	}
	authKey, err := hkdf.Key(sha256.New, sharedKey, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, AuthInfo{}, fmt.Errorf("REALITY HKDF 派生失败: %w", err)
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, AuthInfo{}, fmt.Errorf("创建 REALITY AES cipher 失败: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, AuthInfo{}, fmt.Errorf("创建 REALITY AEAD 失败: %w", err)
	}
	plainText, err := aead.Open(nil, hello.Random[20:], hello.SessionID, hello.AAD)
	if err != nil {
		return nil, AuthInfo{}, fmt.Errorf("REALITY Session ID 认证失败")
	}
	if len(plainText) != 16 {
		return nil, AuthInfo{}, fmt.Errorf("REALITY 认证元数据长度非法")
	}

	var info AuthInfo
	copy(info.ClientVersion[:], plainText[:4])
	info.ClientTime = time.Unix(int64(binary.BigEndian.Uint32(plainText[4:8])), 0)
	copy(info.ShortID[:], plainText[8:16])
	info.ServerName = hello.ServerName
	info.HybridKeyShare = hello.HybridKeyShare

	if _, ok := config.ShortIDs[info.ShortID]; !ok {
		return nil, AuthInfo{}, fmt.Errorf("REALITY Short ID 不在允许列表中")
	}
	if config.MaxTimeDiff > 0 {
		delta := now.Sub(info.ClientTime)
		if delta < 0 {
			delta = -delta
		}
		if delta > config.MaxTimeDiff {
			return nil, AuthInfo{}, fmt.Errorf("REALITY 客户端时间差超出限制")
		}
	}
	return authKey, info, nil
}

type realityCertificateASN1 struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// newRealityCertificate 生成 Ed25519 临时证书，并用 AuthKey 对公钥生成 REALITY HMAC 签名。
// TLS CertificateVerify 仍由对应 Ed25519 私钥正常签名，客户端通过 REALITY 回调验证证书签名。
func newRealityCertificate(authKey []byte) (*tls.Certificate, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serialNumber.Sign() == 0 {
		serialNumber.SetInt64(1)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "REALITY"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		return nil, err
	}

	var parsed realityCertificateASN1
	if rest, err := asn1.Unmarshal(der, &parsed); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("证书 DER 存在尾随数据")
	}
	mac := hmac.New(sha512.New, authKey)
	_, _ = mac.Write(publicKey)
	parsed.SignatureValue = asn1.BitString{
		Bytes:     mac.Sum(nil),
		BitLength: sha512.Size * 8,
	}
	der, err = asn1.Marshal(parsed)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privateKey,
		Leaf:        leaf,
	}, nil
}
