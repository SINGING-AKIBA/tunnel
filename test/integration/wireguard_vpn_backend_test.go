//go:build linux

package integration

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/wireguard"
)

const (
	wireGuardServerInterface = "wg-tunnel-srv"
	wireGuardClientInterface = "wg-tunnel-cli"
	wireGuardServerAddress   = "10.250.0.254"
	wireGuardClientAddress   = "10.250.0.1"
)

func TestLinuxWireGuardVPNBackend(t *testing.T) {
	if os.Getenv("TUNNEL_REQUIRE_WIREGUARD") != "1" {
		t.Skip("set TUNNEL_REQUIRE_WIREGUARD=1 to run privileged VPN backend test")
	}
	for _, binary := range []string{"id", "ip", "wg", "ping"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Fatalf("required command %q unavailable: %v", binary, err)
		}
	}
	uid, err := exec.Command("id", "-u").Output()
	if err != nil || strings.TrimSpace(string(uid)) != "0" {
		t.Fatal("Linux WireGuard VPN backend test requires root and CAP_NET_ADMIN")
	}

	// The client must live in a different network namespace. If both peers are
	// placed in the runner's default namespace, Linux installs local-table routes
	// for both tunnel addresses and sends the server's reply to loopback instead
	// of back through the WireGuard peer.
	namespace := "tunnel-wg-" + strconv.Itoa(os.Getpid())
	if output, err := runWireGuardCommand("ip", "netns", "add", namespace); err != nil {
		t.Fatalf("create client network namespace: %v\n%s", err, output)
	}
	t.Cleanup(func() { _, _ = runWireGuardCommand("ip", "netns", "del", namespace) })

	const (
		hostVeth         = "wgvethh"
		clientVeth       = "wgvethc"
		hostUnderlayIP   = "192.0.2.1/30"
		clientUnderlayIP = "192.0.2.2/30"
	)
	if output, err := runWireGuardCommand("ip", "link", "add", hostVeth, "type", "veth", "peer", "name", clientVeth); err != nil {
		t.Fatalf("create WireGuard test veth pair: %v\n%s", err, output)
	}
	t.Cleanup(func() { _, _ = runWireGuardCommand("ip", "link", "del", hostVeth) })
	if output, err := runWireGuardCommand("ip", "link", "set", clientVeth, "netns", namespace); err != nil {
		t.Fatalf("move client veth into namespace: %v\n%s", err, output)
	}
	requireWireGuardCommand(t, "ip", "addr", "add", hostUnderlayIP, "dev", hostVeth)
	requireWireGuardCommand(t, "ip", "link", "set", "up", "dev", hostVeth)
	requireWireGuardCommand(t, "ip", "netns", "exec", namespace, "ip", "link", "set", "up", "dev", "lo")
	requireWireGuardCommand(t, "ip", "netns", "exec", namespace, "ip", "addr", "add", clientUnderlayIP, "dev", clientVeth)
	requireWireGuardCommand(t, "ip", "netns", "exec", namespace, "ip", "link", "set", "up", "dev", clientVeth)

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
	if device.Address4 != wireGuardClientAddress {
		t.Fatalf("unexpected allocated client address %q", device.Address4)
	}

	privatePath := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(privatePath, []byte(serverPrivate.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listenPort := freeUDPRemotePort(t)
	serverBackend, err := wireguard.NewBackend(wireguard.BackendConfig{
		InterfaceName:  wireGuardServerInterface,
		PrivateKeyPath: privatePath,
		ListenPort:     listenPort,
		Addresses:      []string{wireGuardServerAddress + "/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer serverBackend.Close()
	if err := serverBackend.Sync(registry.Snapshot()); err != nil {
		t.Fatal(err)
	}

	endpoint := net.JoinHostPort("192.0.2.1", strconv.Itoa(listenPort))
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, "ip", "netns", "exec", namespace,
		executable, "-test.run=^TestLinuxWireGuardVPNClientNamespace$", "-test.v")
	child.Env = append(os.Environ(),
		"TUNNEL_WG_CLIENT_CHILD=1",
		"TUNNEL_WG_CLIENT_PRIVATE_KEY="+clientPrivate.String(),
		"TUNNEL_WG_SERVER_PUBLIC_KEY="+serverPrivate.PublicKey().String(),
		"TUNNEL_WG_SERVER_ENDPOINT="+endpoint,
		"TUNNEL_WG_CLIENT_ADDRESS="+device.Address4,
	)
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("Linux WireGuard client namespace test failed: %v\n%s", err, output)
	}
	t.Logf("isolated WireGuard client namespace passed:\n%s", output)

	statsBackend, ok := serverBackend.(wireguard.StatsBackend)
	if !ok {
		t.Fatal("Linux WireGuard backend does not expose peer statistics")
	}
	stats, err := statsBackend.PeerStats()
	if err != nil {
		t.Fatalf("read server peer statistics: %v", err)
	}
	for _, peer := range stats {
		if peer.PublicKey != clientPrivate.PublicKey().String() {
			continue
		}
		if peer.LastHandshake.IsZero() || peer.ReceiveBytes == 0 || peer.TransmitBytes == 0 {
			t.Fatalf("WireGuard data plane did not transfer packets in both directions: %+v", peer)
		}
		t.Logf("WireGuard handshake=%s received=%d sent=%d", peer.LastHandshake.UTC().Format(time.RFC3339), peer.ReceiveBytes, peer.TransmitBytes)
		return
	}
	t.Fatalf("server did not report the registered client peer: %+v", stats)
}

// TestLinuxWireGuardVPNClientNamespace is executed in a child process inside
// an isolated network namespace by TestLinuxWireGuardVPNBackend.
func TestLinuxWireGuardVPNClientNamespace(t *testing.T) {
	if os.Getenv("TUNNEL_WG_CLIENT_CHILD") != "1" {
		t.Skip("executed only inside the isolated WireGuard client namespace")
	}
	privateKey := os.Getenv("TUNNEL_WG_CLIENT_PRIVATE_KEY")
	serverKey := os.Getenv("TUNNEL_WG_SERVER_PUBLIC_KEY")
	endpoint := os.Getenv("TUNNEL_WG_SERVER_ENDPOINT")
	address := os.Getenv("TUNNEL_WG_CLIENT_ADDRESS")
	if privateKey == "" || serverKey == "" || endpoint == "" || address != wireGuardClientAddress {
		t.Fatal("isolated WireGuard client test received incomplete configuration")
	}

	backend, err := wireguard.NewLinuxClientBackend(wireGuardClientInterface)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := backend.Connect(ctx, wireguard.ClientConfig{
		InterfaceName: wireGuardClientInterface,
		PrivateKey:    privateKey,
		ServerKey:     serverKey,
		Endpoint:      endpoint,
		AllowedIPs:    []string{wireGuardServerAddress + "/32"},
		Address4:      address + "/32",
		Keepalive:     time.Second,
	}); err != nil {
		t.Fatal(err)
	}

	route, err := runWireGuardCommand("ip", "route", "get", wireGuardServerAddress)
	if err != nil || !strings.Contains(route, "dev "+wireGuardClientInterface) {
		t.Fatalf("Linux client backend did not install the AllowedIPs route: err=%v route=%q", err, route)
	}
	ping, err := exec.CommandContext(ctx, "ping", "-I", wireGuardClientInterface, "-c", "1", "-W", "5", wireGuardServerAddress).CombinedOutput()
	if err != nil {
		t.Fatalf("ping WireGuard server through isolated tunnel: %v\n%s\nclient wg:\n%s\nclient routes:\n%s",
			err, ping,
			commandOutput("wg", "show", wireGuardClientInterface),
			commandOutput("ip", "-4", "route", "show", "table", "all"))
	}
	t.Logf("VPN data path ping succeeded: %s", strings.TrimSpace(string(ping)))
}

func commandOutput(name string, args ...string) string {
	output, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(output)) + " (err=" + errorText(err) + ")"
}

func errorText(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}
