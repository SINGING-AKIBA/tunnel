package wireguard

import (
	"context"
	"errors"
	"testing"
)

type globalFakeClientBackend struct {
	connectErr            error
	connects, disconnects int
}

func (b *globalFakeClientBackend) Connect(context.Context, ClientConfig) error {
	b.connects++
	return b.connectErr
}
func (b *globalFakeClientBackend) Disconnect(context.Context) error { b.disconnects++; return nil }

type globalFakeSnapshot struct{ restored bool }

func (s *globalFakeSnapshot) Restore(context.Context) error { s.restored = true; return nil }

type globalFakeNetworkBackend struct {
	applyErr error
	snapshot *globalFakeSnapshot
}

func (b *globalFakeNetworkBackend) Apply(context.Context, GlobalPlan) (NetworkSnapshot, error) {
	if b.applyErr != nil {
		return nil, b.applyErr
	}
	b.snapshot = &globalFakeSnapshot{}
	return b.snapshot, nil
}

func TestGlobalClientDisconnectRestoresNetworkBeforeClient(t *testing.T) {
	clientBackend := &globalFakeClientBackend{}
	client, err := NewClient(clientBackend)
	if err != nil {
		t.Fatal(err)
	}
	networkBackend := &globalFakeNetworkBackend{}
	network, err := NewGlobalManager(networkBackend)
	if err != nil {
		t.Fatal(err)
	}
	global, err := NewGlobalClient(client, network)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildGlobalPlan(GlobalPolicy{
		InterfaceName: "tun0", Endpoint: "198.51.100.10:51820",
		IPv4Tunnel: true, DNSServers: []string{"1.1.1.1"}, KillSwitch: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := global.Connect(context.Background(), ClientConfig{}, plan); err != nil {
		t.Fatal(err)
	}
	if err := global.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !networkBackend.snapshot.restored || clientBackend.disconnects != 1 {
		t.Fatalf("network=%+v disconnects=%d", networkBackend.snapshot, clientBackend.disconnects)
	}
}

func TestGlobalClientDisconnectsWhenPolicyFails(t *testing.T) {
	clientBackend := &globalFakeClientBackend{}
	client, _ := NewClient(clientBackend)
	networkBackend := &globalFakeNetworkBackend{applyErr: errors.New("policy failed")}
	network, _ := NewGlobalManager(networkBackend)
	global, _ := NewGlobalClient(client, network)
	plan, _ := BuildGlobalPlan(GlobalPolicy{InterfaceName: "tun0", Endpoint: "198.51.100.10:51820", IPv4Tunnel: true, DNSServers: []string{"1.1.1.1"}, KillSwitch: true})
	if err := global.Connect(context.Background(), ClientConfig{}, plan); err == nil {
		t.Fatal("expected policy error")
	}
	if clientBackend.disconnects != 1 {
		t.Fatalf("disconnects=%d", clientBackend.disconnects)
	}
}
