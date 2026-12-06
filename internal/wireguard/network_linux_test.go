//go:build linux

package wireguard

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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

type fakeSysctlForNetwork struct {
	values map[string]string
	writes map[string]string
}

func (f *fakeSysctlForNetwork) Read(path string) (string, error) { return f.values[path], nil }
func (f *fakeSysctlForNetwork) Write(path, value string) error {
	if f.writes == nil {
		f.writes = map[string]string{}
	}
	f.writes[path] = value
	return nil
}

func TestLinuxForwardingRestoresSysctls(t *testing.T) {
	store := &fakeSysctlForNetwork{values: map[string]string{
		"/proc/sys/net/ipv4/ip_forward":          "0",
		"/proc/sys/net/ipv6/conf/all/forwarding": "0",
	}}
	forwarding, err := NewLinuxForwardingWithStore(store)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := forwarding.Apply(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if store.writes["/proc/sys/net/ipv4/ip_forward"] != "1" || store.writes["/proc/sys/net/ipv6/conf/all/forwarding"] != "1" {
		t.Fatalf("writes: %+v", store.writes)
	}
	if err := snapshot.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.writes["/proc/sys/net/ipv4/ip_forward"] != "0" || store.writes["/proc/sys/net/ipv6/conf/all/forwarding"] != "0" {
		t.Fatalf("restore: %+v", store.writes)
	}
}

func TestNftScriptUsesValidatedCanonicalInputs(t *testing.T) {
	script := buildNftScript("tunnel_wg_nat", "eth0", "wg0", "10.240.0.0/16", "fd00:240::/48")
	if !strings.Contains(script, `add table inet tunnel_wg_nat`) ||
		!strings.Contains(script, `add chain inet tunnel_wg_nat postrouting`) ||
		strings.Count(script, `add rule inet tunnel_wg_nat postrouting`) != 2 ||
		!strings.Contains(script, `oifname "eth0"`) ||
		strings.Count(script, "masquerade") != 2 {
		t.Fatalf("script: %s", script)
	}
	if !strings.Contains(script, "10.240.0.0/16") || !strings.Contains(script, "fd00:240::/48") {
		t.Fatalf("networks: %s", script)
	}
}

func TestLinuxGlobalBackendRejectsMismatchedPlan(t *testing.T) {
	backend := &LinuxGlobalBackend{interfaceName: "wg0", endpoint: "198.51.100.10:51820"}
	plan, err := BuildGlobalPlan(GlobalPolicy{
		InterfaceName: "tun0", Endpoint: "198.51.100.10:51820",
		IPv4Tunnel: true, DNSServers: []string{"1.1.1.1"}, KillSwitch: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Apply(context.Background(), plan); err == nil {
		t.Fatal("expected interface mismatch")
	}
}

func TestValidateInterfaceName(t *testing.T) {
	for _, name := range []string{"eth0", "ens3", "wg-tunnel-srv", "enp0s3"} {
		if err := validateInterfaceName(name); err != nil {
			t.Errorf("valid interface name %q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"", "eth 0", "eth\\t0", "eth\\r0", "eth\\n0", "eth\\\\0", "eth\\\"0", "eth'0"} {
		if err := validateInterfaceName(name); err == nil {
			t.Errorf("invalid interface name %q accepted", name)
		}
	}
}

func TestLinuxNATUsesSameTableForInstallAndCleanup(t *testing.T) {
	var deletes []string
	var script string
	manager, err := NewLinuxNATManagerWithRunner(func(_ context.Context, args []string, input string) error {
		switch strings.Join(args, " ") {
		case "-f -":
			script = input
		case "delete table inet tunnel_wg_nat":
			deletes = append(deletes, args[3])
		default:
			t.Fatalf("unexpected nft arguments: %v", args)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	snapshot, err := manager.Apply(ctx, LinuxNATConfig{
		WANInterface: "eth0", WireGuardInterface: "wg0", IPv4Network: "10.240.3.4/16",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if len(deletes) != 2 || !strings.Contains(script, `add table inet tunnel_wg_nat`) ||
		!strings.Contains(script, "ip saddr 10.240.0.0/16 masquerade") {
		t.Fatalf("unexpected NAT install or cleanup: %q; deletes: %v", script, deletes)
	}
}
