//go:build linux

package wireguard

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestResolverBackendRestoresFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	original := []byte("nameserver 192.0.2.1\n")
	if err := os.WriteFile(path, original, 0o644); err != nil {
		t.Fatal(err)
	}
	backend, err := NewFileResolverBackend(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := backend.Apply(context.Background(), []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == string(original) {
		t.Fatal("resolver file was not changed")
	}
	if err := snapshot.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(original) {
		t.Fatalf("restored content %q", data)
	}
}

func TestRouteForSpec(t *testing.T) {
	plan, err := BuildGlobalPlan(GlobalPolicy{
		InterfaceName: "tun0", Endpoint: "198.51.100.10:51820",
		IPv4Tunnel: true, DNSServers: []string{"1.1.1.1"}, KillSwitch: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	route, err := routeForSpec(7, plan.Endpoint, plan.Routes[1])
	if err != nil {
		t.Fatal(err)
	}
	if route.LinkIndex != 7 || route.Dst == nil {
		t.Fatalf("route: %+v", route)
	}
	block, err := routeForSpec(7, plan.Endpoint, plan.Routes[2])
	if err != nil {
		t.Fatal(err)
	}
	if block.Type != 6 {
		t.Fatalf("expected blackhole route, got %d", block.Type)
	}
}
