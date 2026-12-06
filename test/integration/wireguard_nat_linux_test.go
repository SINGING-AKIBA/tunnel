//go:build linux

package integration

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"tunnel/internal/wireguard"
)

// Called by the already-required Linux VPN job. The router, client and exit
// namespaces isolate all interfaces, sysctls and firewall changes from the host.
func testLinuxWireGuardNAT(t *testing.T) {
	for _, tool := range []string{"nft", "ip", "ping"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("required NAT regression tool %s: %v", tool, err)
		}
	}

	prefix := fmt.Sprintf("tunnel-nat-%d", os.Getpid())
	router, client, exit := prefix+"-router", prefix+"-client", prefix+"-exit"
	for _, ns := range []string{router, client, exit} {
		requireWireGuardCommand(t, "ip", "netns", "add", ns)
		t.Cleanup(func() {
			if out, err := runWireGuardCommand("ip", "netns", "del", ns); err != nil {
				t.Errorf("remove NAT test namespace %s: %v: %s", ns, err, out)
			}
		})
	}
	ip := func(ns string, args ...string) {
		t.Helper()
		requireWireGuardCommand(t, "ip", append([]string{"-n", ns}, args...)...)
	}

	ip(router, "link", "add", "wg-input", "type", "veth", "peer", "name", "nat-client", "netns", client)
	ip(router, "link", "add", "nat-wan", "type", "veth", "peer", "name", "nat-exit", "netns", exit)
	for _, link := range []struct{ ns, dev, addr string }{
		{router, "wg-input", "10.244.0.1/24"},
		{client, "nat-client", "10.244.0.2/24"},
		{router, "nat-wan", "192.0.2.1/30"},
		{exit, "nat-exit", "192.0.2.2/30"},
	} {
		ip(link.ns, "addr", "add", link.addr, "dev", link.dev)
		ip(link.ns, "link", "set", link.dev, "up")
	}
	ip(client, "route", "add", "192.0.2.0/30", "via", "10.244.0.1")
	// The exit has no route back to 10.244.0.0/24. If NAT doesn't rewrite
	// the source, an echo reply to the client's address cannot get back.
	requireWireGuardCommand(t, "ip", "netns", "exec", router, "sysctl", "-qw", "net.ipv4.ip_forward=0")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, "ip", "netns", "exec", router,
		executable, "-test.run=^TestLinuxWireGuardNATRouterNamespace$", "-test.v")
	child.Env = append(os.Environ(), "TUNNEL_NAT_CLIENT_NS="+client)
	out, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("real Linux NAT regression failed: %v\n%s", err, out)
	}
	t.Logf("real nftables install, IPv4 forwarding and cleanup verified:\n%s", out)
}

func TestLinuxWireGuardNATRouterNamespace(t *testing.T) {
	client := os.Getenv("TUNNEL_NAT_CLIENT_NS")
	if client == "" {
		t.Skip("NAT router helper is launched in an isolated network namespace")
	}
	ctx := context.Background()
	snapshot, err := wireguard.NewLinuxNetworkManager().Apply(ctx, wireguard.LinuxNetworkConfig{
		WANInterface: "nat-wan", WireGuardInterface: "wg-input", IPv4Network: "10.244.0.0/24",
		EnableForwarding: true, EnableNAT: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	restored := false
	t.Cleanup(func() {
		if !restored {
			if err := snapshot.Restore(ctx); err != nil {
				t.Errorf("restore NAT and forwarding: %v", err)
			}
		}
	})
	got := requireWireGuardCommand(t, "nft", "list", "table", "inet", "tunnel_wg_nat")
	if !strings.Contains(got, "masquerade") {
		t.Fatal("expected installed masquerade rule")
	}
	ping := []string{"netns", "exec", client, "ping", "-n", "-c", "1", "-W", "2", "192.0.2.2"}
	requireWireGuardCommand(t, "ip", ping...)
	if err := snapshot.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	restored = true
	tables := requireWireGuardCommand(t, "nft", "list", "tables")
	if strings.Contains(tables, "tunnel_wg_nat") {
		t.Fatalf("NAT table was not removed: %q", tables)
	}
	if forwarding := requireWireGuardCommand(t, "sysctl", "-n", "net.ipv4.ip_forward"); strings.TrimSpace(forwarding) != "0" {
		t.Fatalf("IPv4 forwarding not restored: %q", forwarding)
	}
	if _, err := runWireGuardCommand("ip", ping...); err == nil {
		t.Fatal("isolated client can still reach the exit after NAT and forwarding removal")
	}
}
