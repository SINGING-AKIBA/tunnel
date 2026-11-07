package wireguard

import (
	"context"
	"errors"
	"testing"
)

func TestBuildGlobalPlanDefaultsToBlockedIPv6(t *testing.T) {
	plan, err := BuildGlobalPlan(GlobalPolicy{
		InterfaceName: "tun0",
		Endpoint:      "198.51.100.10:51820",
		IPv4Tunnel:    true,
		DNSServers:    []string{"1.1.1.1", "2606:4700:4700::1111"},
		KillSwitch:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Routes) != 3 || !plan.Routes[2].Block {
		t.Fatalf("unexpected routes: %+v", plan.Routes)
	}
	if !plan.KillSwitch || plan.MTU != 1420 {
		t.Fatalf("unexpected safety defaults: %+v", plan)
	}
}

func TestBuildGlobalPlanRejectsUnsafeSettings(t *testing.T) {
	base := GlobalPolicy{
		InterfaceName: "tun0",
		Endpoint:      "vpn.example.com:51820",
		IPv4Tunnel:    true,
		DNSServers:    []string{"1.1.1.1"},
		KillSwitch:    true,
	}
	for _, mutate := range []func(*GlobalPolicy){
		func(p *GlobalPolicy) { p.Endpoint = "vpn.example.com:51820" },
		func(p *GlobalPolicy) { p.KillSwitch = false },
		func(p *GlobalPolicy) { p.DNSServers = nil },
		func(p *GlobalPolicy) { p.MTU = 900 },
	} {
		candidate := base
		mutate(&candidate)
		if _, err := BuildGlobalPlan(candidate); err == nil {
			t.Fatal("expected unsafe global policy rejection")
		}
	}
}

type memorySnapshot struct{ restored bool }

func (s *memorySnapshot) Restore(context.Context) error { s.restored = true; return nil }

type memoryBackend struct {
	applyErr error
	applied  int
	snapshot *memorySnapshot
}

func (b *memoryBackend) Apply(context.Context, GlobalPlan) (NetworkSnapshot, error) {
	if b.applyErr != nil {
		return nil, b.applyErr
	}
	b.applied++
	b.snapshot = &memorySnapshot{}
	return b.snapshot, nil
}

func TestGlobalManagerAppliesOnceAndRestores(t *testing.T) {
	backend := &memoryBackend{}
	manager, err := NewGlobalManager(backend)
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
	if err := manager.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if err := manager.Apply(context.Background(), plan); err == nil {
		t.Fatal("expected duplicate apply rejection")
	}
	if err := manager.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !backend.snapshot.restored {
		t.Fatal("snapshot was not restored")
	}
	if err := manager.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
}

var _ = errors.New
