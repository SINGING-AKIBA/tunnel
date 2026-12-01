package integration

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/wireguard"
)

func logWireGuardDiagnostic(t *testing.T, label string, args ...string) {
	t.Helper()
	output, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	t.Logf("%s (err=%v):\n%s", label, err, strings.TrimSpace(string(output)))
}

func TestLinuxWireGuardVPNBackend(t *testing.T) {
	if os.Getenv("TUNNEL_REQUIRE_WIREGUARD") != "1" {
		t.Skip("set TUNNEL_REQUIRE_WIREGUARD=1 to run privileged VPN backend test")
	}
	for _, binary := range []string{"id", "ip", "ping"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Fatalf("required command %q unavailable: %v", binary, err)
		}
	}
	uid, err := exec.Command("id", "-u").Output()
	if err != nil || strings.TrimSpace(string(uid)) != "0" {
		t.Fatal("Linux WireGuard VPN backend test requires root and CAP_NET_ADMIN")
	}

	serverPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(t.TempDir(), "wireguard-state.json")
	registry, err := wireguard.NewRegistry(statePath, "10.250.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	device, err := registry.CreateDevice("integration-user", "integration-client", clientPrivate.PublicKey().String())
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(privatePath, []byte(serverPrivate.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	serverBackend, err := wireguard.NewBackend(wireguard.BackendConfig{
		InterfaceName:  "wg-tunnel-srv",
		PrivateKeyPath: privatePath,
		ListenPort:     51820,
		Addresses:      []string{"10.250.0.254/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer serverBackend.Close()
	if err := serverBackend.Sync(registry.Snapshot()); err != nil {
		t.Fatal(err)
	}

	clientBackend, err := wireguard.NewLinuxClientBackend("wg-tunnel-cli")
	if err != nil {
		t.Fatal(err)
	}
	defer clientBackend.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := clientBackend.Connect(ctx, wireguard.ClientConfig{
		InterfaceName: "wg-tunnel-cli",
		PrivateKey:    clientPrivate.String(),
		ServerKey:     serverPrivate.PublicKey().String(),
		Endpoint:      net.JoinHostPort("127.0.0.1", "51820"),
		AllowedIPs:    []string{"10.250.0.254/32"},
		Address4:      device.Address4 + "/32",
		Keepalive:     time.Second,
	}); err != nil {
		t.Fatal(err)
	}

	link, err := netlink.LinkByName("wg-tunnel-cli")
	if err != nil {
		t.Fatal(err)
	}
	_, routeNetwork, err := net.ParseCIDR("10.250.0.254/32")
	if err != nil {
		t.Fatal(err)
	}
	route := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: routeNetwork}
	if err := netlink.RouteAdd(route); err != nil && !errors.Is(err, syscall.EEXIST) {
		t.Fatal(err)
	}
	defer netlink.RouteDel(route)

	var lastOutput []byte
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		cmd := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "2", "-I", "wg-tunnel-cli", "10.250.0.254")
		lastOutput, lastErr = cmd.CombinedOutput()
		if lastErr == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("WireGuard backend ping timed out: %v\n%s", ctx.Err(), lastOutput)
		case <-time.After(500 * time.Millisecond):
		}
	}
	t.Logf("WireGuard backend ping failed after retries: %v\n%s", lastErr, lastOutput)
	logWireGuardDiagnostic(t, "client WireGuard device", "wg", "show", "wg-tunnel-cli")
	logWireGuardDiagnostic(t, "server WireGuard device", "wg", "show", "wg-tunnel-srv")
	logWireGuardDiagnostic(t, "client interface", "ip", "-details", "-statistics", "link", "show", "dev", "wg-tunnel-cli")
	logWireGuardDiagnostic(t, "server interface", "ip", "-details", "-statistics", "link", "show", "dev", "wg-tunnel-srv")
	logWireGuardDiagnostic(t, "IPv4 addresses", "ip", "-4", "addr", "show")
	logWireGuardDiagnostic(t, "IPv4 routes", "ip", "-4", "route", "show", "table", "all")
	logWireGuardDiagnostic(t, "route to VPN gateway", "ip", "-4", "route", "get", "10.250.0.254")
	logWireGuardDiagnostic(t, "UDP listeners", "ss", "-lunp")
	logWireGuardDiagnostic(t, "nftables rules", "nft", "list", "ruleset")
	logWireGuardDiagnostic(t, "iptables rules", "iptables", "-nvL")
	t.Fatalf("WireGuard backend ping failed after retries: %v", lastErr)
}
