package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/wireguard"
)

type captureWireGuardBackend struct {
	state      wireguard.State
	syncCalls  int
}

func (b *captureWireGuardBackend) Sync(state wireguard.State) error {
	b.state = state
	b.syncCalls++
	return nil
}

func (b *captureWireGuardBackend) Close() error { return nil }

func TestEnrollWireGuardUsesIdentityBoundToInvitation(t *testing.T) {
	registry, err := wireguard.NewRegistry("", "10.250.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	_, enrollmentToken, err := registry.CreateEnrollment("alice", "alice-laptop", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPath := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(privateKeyPath, []byte(serverPrivate.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	backend := &captureWireGuardBackend{}
	srv := &Server{
		wireguardRegistry: registry,
		wireguardBackend:  backend,
	}
	response, err := srv.enrollWireGuard(&msg.Message{
		WireGuardEnrollmentToken: enrollmentToken,
		WireGuardPublicKey:       clientPrivate.PublicKey().String(),
		// 用户 ID 和设备 ID 故意留空：邀请码记录是身份的唯一来源。
	}, config.ServerConfig{
		WireGuardPrivateKeyPath: privateKeyPath,
		WireGuardEndpoint:       "vpn.example.com:51820",
		WireGuardIPv4Address:    "10.250.0.254/24",
	})
	if err != nil {
		t.Fatal(err)
	}

	device, err := registry.Get("alice-laptop")
	if err != nil {
		t.Fatal(err)
	}
	if device.UserID != "alice" || device.PublicKey != clientPrivate.PublicKey().String() {
		t.Fatalf("unexpected enrolled device: %+v", device)
	}
	if response.WireGuardServerKey != serverPrivate.PublicKey().String() ||
		response.WireGuardEndpoint != "vpn.example.com:51820" ||
		response.WireGuardAddress4 != device.Address4+"/32" ||
		len(response.WireGuardAllowedIPs) != 1 ||
		response.WireGuardAllowedIPs[0] != "10.250.0.254/32" {
		t.Fatalf("unexpected enrollment response: %+v", response)
	}
	if backend.syncCalls != 1 || backend.state.Devices["alice-laptop"].PublicKey != clientPrivate.PublicKey().String() {
		t.Fatalf("server backend was not synchronized with enrolled device: %+v", backend)
	}
}
