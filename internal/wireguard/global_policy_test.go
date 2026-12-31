package wireguard

import (
	"context"
	"net/netip"
	"slices"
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
		Endpoint:      "198.51.100.10:51820",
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

func lanTestPlan(t *testing.T) GlobalPlan {
	t.Helper()
	plan, err := BuildGlobalPlan(GlobalPolicy{
		InterfaceName: "TunnelTest", Endpoint: "192.168.1.80:51820", Control: "192.168.1.81:7000",
		IPv4Tunnel: true, KillSwitch: true, BypassLAN: true,
		TunnelIPs:  []string{"10.240.0.1/32", "10.240.1.2", "172.18.22.0/24", "0.0.0.0/0", "::/0"},
		DNSServers: []string{"1.1.1.1", "192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func checkLANPrefixes(t *testing.T, prefixes []netip.Prefix) {
	t.Helper()
	for raw, want := range map[string]bool{
		"192.168.1.34": true, "10.0.0.9": true, "172.16.1.1": true, "172.31.255.254": true,
		"192.168.1.80": false, "192.168.1.81": false, "192.168.1.1": false, "10.240.0.1": false,
		"10.240.1.2": false, "172.18.22.42": false, "172.32.0.1": false, "1.1.1.1": false, "fc00::1": false,
	} {
		addr := netip.MustParseAddr(raw)
		if got := slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) }); got != want {
			t.Errorf("LAN exception for %s = %v", raw, got)
		}
	}
}

func TestGlobalBypassLAN(t *testing.T) {
	p := lanTestPlan(t)
	checkLANPrefixes(t, p.directLAN(p.Control.Addr()))
	p.BypassLAN = false
	if len(p.directLAN(p.Control.Addr())) != 0 {
		t.Fatal("LAN access remained enabled")
	}
	policy := GlobalPolicy{
		InterfaceName: "TunnelTest", Endpoint: p.Endpoint.String(), Control: p.Control.String(),
		IPv4Tunnel: true, KillSwitch: true, BypassLAN: true,
	}
	for _, addr := range []netip.Addr{p.Endpoint.Addr(), p.Control.Addr()} {
		policy.DNSServers = []string{addr.String()}
		if _, err := BuildGlobalPlan(policy); err == nil {
			t.Fatal("DNS must remain inside VPN")
		}
	}
	policy.DNSServers = []string{"1.1.1.1"}
	policy.TunnelIPs = []string{"invalid"}
	if _, err := BuildGlobalPlan(policy); err == nil {
		t.Fatal("invalid WireGuard range")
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
