package reality

import (
	"context"
	"crypto/ecdh"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	realitytls "tunnel/internal/reality/tls"
)

// Config 是 Tunnel 原生 REALITY 入站的监听器级配置。
// FallbackTarget 只由管理员配置；每个连接都使用该固定地址，不接受客户端覆盖。
type Config struct {
	PrivateKey            *ecdh.PrivateKey
	ServerNames           map[string]struct{}
	ShortIDs              map[[8]byte]struct{}
	MaxTimeDiff           time.Duration
	FallbackTarget        string
	HandshakeTimeout      time.Duration
	FallbackTimeout       time.Duration
	FallbackUploadLimit   uint64
	FallbackDownloadLimit uint64
	Show                  bool // Enables non-secret handshake diagnostics.
}

// AuthInfo 是通过 REALITY 认证后的客户端元数据。
type AuthInfo struct {
	ClientVersion  [3]byte
	ClientTime     time.Time
	ShortID        [8]byte
	ServerName     string
	HybridKeyShare bool
}

// Validate 在启动监听器前验证密钥、SNI、Short ID 和固定 fallback 地址。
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
	for name := range c.ServerNames {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("REALITY SNI 不能为空")
		}
	}
	if len(c.ShortIDs) == 0 {
		return fmt.Errorf("REALITY 至少需要一个 Short ID")
	}
	if c.MaxTimeDiff < 0 {
		return fmt.Errorf("REALITY 最大时间差不能为负数")
	}
	if c.HandshakeTimeout < 0 || c.FallbackTimeout < 0 {
		return fmt.Errorf("REALITY 握手和 fallback 超时不能为负数")
	}
	host, port, err := net.SplitHostPort(c.FallbackTarget)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("REALITY fallback target 必须是固定的 host:port 地址")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("REALITY fallback target 端口必须在 1-65535 之间")
	}
	return nil
}

// Accept 使用 Tunnel 内部维护的 TLS 1.3 fork 完成 REALITY 握手。
// 认证失败时，内部 REALITY listener 将连接转发到管理员配置的固定 fallback target；
// 此时返回错误，调用方不得再次转发或将访客输入用作拨号地址。
func Accept(ctx context.Context, conn net.Conn, config Config) (*realitytls.Conn, AuthInfo, error) {
	if conn == nil {
		return nil, AuthInfo{}, fmt.Errorf("REALITY 连接不能为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := config.Validate(); err != nil {
		_ = conn.Close()
		return nil, AuthInfo{}, err
	}

	handshakeTimeout := config.HandshakeTimeout
	if handshakeTimeout == 0 {
		handshakeTimeout = 15 * time.Second
	}
	fallbackTimeout := config.FallbackTimeout
	if fallbackTimeout == 0 {
		fallbackTimeout = 2 * time.Minute
	}
	if err := conn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		_ = conn.Close()
		return nil, AuthInfo{}, fmt.Errorf("设置 REALITY 握手 deadline 失败: %w", err)
	}

	dialer := &net.Dialer{}
	dialFallback := func(dialCtx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != config.FallbackTarget {
			return nil, fmt.Errorf("REALITY fallback 只允许访问管理员配置的固定 target")
		}
		targetCtx, cancel := context.WithTimeout(dialCtx, handshakeTimeout)
		defer cancel()
		target, err := dialer.DialContext(targetCtx, "tcp", config.FallbackTarget)
		if err != nil {
			return nil, err
		}
		if err := target.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
			_ = target.Close()
			return nil, err
		}
		return target, nil
	}

	serverNames := make(map[string]bool, len(config.ServerNames))
	for name := range config.ServerNames {
		serverNames[name] = true
	}
	shortIDs := make(map[[8]byte]bool, len(config.ShortIDs))
	for shortID := range config.ShortIDs {
		shortIDs[shortID] = true
	}

	tlsConfig := &realitytls.Config{
		Show:                   config.Show,
		SessionTicketsDisabled: true,
		DialContext:            dialFallback,
		Type:                   "tcp",
		Dest:                   config.FallbackTarget,
		ServerNames:            serverNames,
		PrivateKey:             config.PrivateKey,
		MaxTimeDiff:            config.MaxTimeDiff,
		HandshakeTimeout:       handshakeTimeout,
		FallbackTimeout:        fallbackTimeout,
		ShortIds:               shortIDs,
		LimitFallbackUpload: realitytls.LimitFallback{
			BytesPerSec:      config.FallbackUploadLimit,
			BurstBytesPerSec: config.FallbackUploadLimit,
		},
		LimitFallbackDownload: realitytls.LimitFallback{
			BytesPerSec:      config.FallbackDownloadLimit,
			BurstBytesPerSec: config.FallbackDownloadLimit,
		},
	}

	tlsConn, err := realitytls.Server(ctx, conn, tlsConfig)
	if err != nil {
		_ = conn.Close()
		return nil, AuthInfo{}, fmt.Errorf("REALITY 握手或固定 fallback 处理失败: %w", err)
	}
	_ = tlsConn.SetDeadline(time.Time{})

	info := AuthInfo{
		ClientVersion:  tlsConn.ClientVer,
		ClientTime:     tlsConn.ClientTime,
		ShortID:        tlsConn.ClientShortId,
		ServerName:     tlsConn.ServerName,
		HybridKeyShare: tlsConn.HybridKeyShare,
	}
	return tlsConn, info, nil
}
