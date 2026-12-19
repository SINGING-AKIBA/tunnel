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
	"strings"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/wireguard"
)

var ErrControlTLSIdentityMismatch = errors.New("control TLS identity does not match the enrollment invitation")

// dialControl uses certificate-pinned TLS for WireGuard invitation/device
// authentication. Legacy reverse-tunnel clients with the shared server token
// continue to use the existing plain control protocol until migrated.
func dialControl(ctx context.Context, cfg config.ClientConfig) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	address := net.JoinHostPort(cfg.ServerAddr, fmt.Sprint(cfg.ServerPort))
	dialer := net.Dialer{Timeout: 15 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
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
