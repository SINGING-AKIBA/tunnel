package client

import (
	"errors"
	"testing"
)

func TestWireGuardEnrollmentRejection(t *testing.T) {
	for _, tt := range []struct {
		name       string
		invitation bool
		reply      string
		pause      bool
	}{
		{"duplicate public key or id", true, "wireguard device already exists", true},
		{"expired invitation", true, "invalid wireguard enrollment token: enrollment expired", true},
		{"invalid invitation", true, "invalid wireguard enrollment token", true},
		{"rate limited", true, "WireGuard 注册/设备认证尝试过多，请 20 秒后重试", false},
		{"temporary error", true, "i/o timeout", false},
		{"not enrolling", false, "wireguard device already exists", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := wireGuardEnrollmentRejection(tt.invitation, tt.reply)
			if errors.Is(err, errWireGuardEnrollmentNeedsInput) != tt.pause {
				t.Fatalf("pause=%v, err=%v", tt.pause, err)
			}
		})
	}
}
