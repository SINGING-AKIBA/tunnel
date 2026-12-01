package client

import (
	"context"
	"path/filepath"
	"testing"

	"tunnel/internal/config"
	"tunnel/internal/wireguard"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeWireGuardBackend struct {
	connectCalls    int
	disconnectCalls int
	closeCalls      int
}

func (b *fakeWireGuardBackend) Connect(context.Context, wireguard.ClientConfig) error {
	b.connectCalls++
	return nil
}

func (b *fakeWireGuardBackend) Disconnect(context.Context) error {
	b.disconnectCalls++
	return nil
}

func (b *fakeWireGuardBackend) Close() error {
	b.closeCalls++
	return nil
}

func newWireGuardTestClient(t *testing.T) *Client {
	t.Helper()
	store, err := config.NewStore(filepath.Join(t.TempDir(), "client.json"), config.DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "wireguard-client.key")
	if err := store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardEnabled = true
		cfg.WireGuardAutoConnect = true
		cfg.WireGuardPrivateKeyPath = keyPath
		cfg.WireGuardServerKey = serverPrivate.PublicKey().String()
		cfg.WireGuardEndpoint = "127.0.0.1:51820"
		cfg.WireGuardAllowedIPs = []string{"10.250.0.254/32"}
		cfg.WireGuardAddress4 = "10.250.0.1/32"
		cfg.WireGuardKeepaliveSeconds = 25
	}); err != nil {
		t.Fatal(err)
	}
	return New(store)
}

func TestConnectWireGuardIsIdempotent(t *testing.T) {
	client := newWireGuardTestClient(t)
	backend := &fakeWireGuardBackend{}
	factoryCalls := 0
	client.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) {
		factoryCalls++
		return backend, nil
	}

	if err := client.ConnectWireGuard(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.ConnectWireGuard(context.Background()); err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 1 || backend.connectCalls != 1 {
		t.Fatalf("repeated connect created %d backends and called Connect %d times", factoryCalls, backend.connectCalls)
	}

	if err := client.DisconnectWireGuard(context.Background()); err != nil {
		t.Fatal(err)
	}
	if backend.disconnectCalls != 1 || backend.closeCalls != 1 {
		t.Fatalf("disconnect=%d close=%d, want one each", backend.disconnectCalls, backend.closeCalls)
	}
}

func TestConnectWireGuardReplacesChangedEndpoint(t *testing.T) {
	client := newWireGuardTestClient(t)
	first := &fakeWireGuardBackend{}
	second := &fakeWireGuardBackend{}
	backends := []*fakeWireGuardBackend{first, second}
	factoryCalls := 0
	client.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) {
		backend := backends[factoryCalls]
		factoryCalls++
		return backend, nil
	}

	if err := client.ConnectWireGuard(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardEndpoint = "vpn.example.com:51820"
	}); err != nil {
		t.Fatal(err)
	}
	if err := client.ConnectWireGuard(context.Background()); err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 2 || first.disconnectCalls != 1 || first.closeCalls != 1 || second.connectCalls != 1 {
		t.Fatalf("factory=%d first disconnect/close=%d/%d second connect=%d",
			factoryCalls, first.disconnectCalls, first.closeCalls, second.connectCalls)
	}
}
