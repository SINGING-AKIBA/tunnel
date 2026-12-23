package client

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/wireguard"
)

var ErrControlTLSIdentityMismatch = errors.New("control TLS identity does not match the enrollment invitation")

// Windows 全局策略只放行 IPv4 控制连接，首次注册成功后会自动连接 VPN。
// 单独运行服务分享或应用代理时，保留系统的双栈拨号选择。
func controlDialNetwork(cfg config.ClientConfig) string {
	if runtime.GOOS == "windows" && strings.TrimSpace(cfg.WireGuardMode) == "global" &&
		((cfg.WireGuardEnabled && cfg.WireGuardAutoConnect) || strings.TrimSpace(cfg.WireGuardEnrollmentToken) != "") {
		return "tcp4"
	}
	return "tcp"
}

// dialControl uses certificate-pinned TLS for WireGuard invitation/device
// authentication. Legacy reverse-tunnel clients with the shared server token
// continue to use the existing plain control protocol until migrated.
func dialControl(ctx context.Context, cfg config.ClientConfig) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	address := net.JoinHostPort(cfg.ServerAddr, fmt.Sprint(cfg.ServerPort))
	dialer := net.Dialer{Timeout: 15 * time.Second}
	network := controlDialNetwork(cfg)
	raw, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		if network == "tcp4" {
			return nil, fmt.Errorf("Windows 全局模式需要可达的 IPv4 控制地址，无法连接 %s: %w", address, err)
		}
		return nil, fmt.Errorf("connect %s: %w", address, err)
	}

	fingerprint := strings.ToLower(strings.TrimSpace(cfg.WireGuardServerFingerprint))
	if invitation := strings.TrimSpace(cfg.WireGuardEnrollmentToken); invitation != "" {
		_, invitationFingerprint, parseErr := wireguard.ParseEnrollmentCode(invitation)
		if parseErr != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("parse WireGuard invitation: %w", parseErr)
		}
		if invitationFingerprint != "" {
			fingerprint = invitationFingerprint
		}
	}

	requiresPinnedTLS := fingerprint != "" ||
		(cfg.Token == "" && (cfg.WireGuardEnrollmentToken != "" || cfg.WireGuardDeviceToken != ""))
	if requiresPinnedTLS && fingerprint == "" {
		_ = raw.Close()
		return nil, errors.New("此邀请码未绑定服务端 TLS 指纹，请管理员重新生成安全邀请码")
	}
	if fingerprint == "" {
		return raw, nil
	}

	tlsConn := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         cfg.ServerAddr,
		InsecureSkipVerify: true, // VerifyConnection below pins the exact invitation fingerprint.
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("server did not present a TLS certificate")
			}
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			actual := hex.EncodeToString(sum[:])
			if subtle.ConstantTimeCompare([]byte(actual), []byte(fingerprint)) != 1 {
				return ErrControlTLSIdentityMismatch
			}
			return nil
		},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("verify pinned control TLS connection: %w", err)
	}
	return tlsConn, nil
}
