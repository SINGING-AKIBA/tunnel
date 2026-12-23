package client

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/config"
	"tunnel/internal/wireguard"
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

type fakeWireGuardNetworkBackend struct {
	applyCalls   int
	restoreCalls int
	restoreErr   error
}

func (b *fakeWireGuardNetworkBackend) Apply(context.Context, wireguard.GlobalPlan) (wireguard.NetworkSnapshot, error) {
	b.applyCalls++
	return &fakeWireGuardNetworkSnapshot{backend: b}, nil
}

type fakeWireGuardNetworkSnapshot struct {
	backend *fakeWireGuardNetworkBackend
}

func (s *fakeWireGuardNetworkSnapshot) Restore(context.Context) error {
	s.backend.restoreCalls++
	return s.backend.restoreErr
}

type fakeWireGuardAppProxy struct{}

func (fakeWireGuardAppProxy) Serve(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func injectFakeWireGuardSession(client *Client) *fakeWireGuardNetworkBackend {
	network := &fakeWireGuardNetworkBackend{}
	client.newWireGuardAppProxyRouteBackend = func(string) (wireguard.NetworkBackend, error) {
		return network, nil
	}
	client.newWireGuardAppProxy = func(wireguard.AppProxyConfig) (wireguard.AppProxyRunner, error) {
		return fakeWireGuardAppProxy{}, nil
	}
	return network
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
	network := injectFakeWireGuardSession(client)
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
	if network.applyCalls != 1 || network.restoreCalls != 1 {
		t.Fatalf("network apply/restore=%d/%d, want one each", network.applyCalls, network.restoreCalls)
	}
}

func TestConnectWireGuardReplacesChangedEndpoint(t *testing.T) {
	client := newWireGuardTestClient(t)
	injectFakeWireGuardSession(client)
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

func TestWireGuardFailedRestoreCanBeRetried(t *testing.T) {
	c := newClientForLifecycleTest(t)
	backend := &fakeWireGuardBackend{}
	client, err := wireguard.NewClient(backend)
	if err != nil {
		t.Fatal(err)
	}
	restoreErr := errors.New("network restore failed")
	network := &fakeWireGuardNetworkBackend{restoreErr: restoreErr}
	manager, err := wireguard.NewGlobalManager(network)
	if err != nil {
		t.Fatal(err)
	}
	session, err := wireguard.NewClientSession(client, manager, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Connect(t.Context(), wireguard.ClientConfig{}, &wireguard.GlobalPlan{}); err != nil {
		t.Fatal(err)
	}
	c.wireguardClient, c.wireguardSession, c.wireguardBackend = client, session, backend
	if err := c.DisconnectWireGuard(t.Context()); !errors.Is(err, restoreErr) {
		t.Fatalf("disconnect lost restore error: %v", err)
	}
	if status := c.WireGuardStatus(); status.State != wireguard.ClientError || !status.CleanupPending || !strings.Contains(status.LastError, restoreErr.Error()) {
		t.Fatalf("cleanup failure missing from status: %+v", status)
	}
	if err := c.ConnectWireGuard(t.Context()); !errors.Is(err, restoreErr) {
		t.Fatalf("reconnect skipped pending cleanup: %v", err)
	}
	if network.restoreCalls != 2 || backend.disconnectCalls != 0 || backend.closeCalls != 0 {
		t.Fatalf("pending cleanup: restores=%d backend=%+v", network.restoreCalls, backend)
	}
	network.restoreErr = nil
	for range 2 {
		if err := c.DisconnectWireGuard(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if network.restoreCalls != 3 || backend.disconnectCalls != 1 || backend.closeCalls != 1 {
		t.Fatalf("after cleanup: restores=%d backend=%+v", network.restoreCalls, backend)
	}
	if status := c.WireGuardStatus(); status.State != wireguard.ClientDisconnected || status.CleanupPending || status.LastError != "" {
		t.Fatalf("stale cleanup error: %+v", status)
	}
}
