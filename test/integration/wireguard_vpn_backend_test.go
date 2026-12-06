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
	wireGuardServerInterface  = "wg-tunnel-srv"
	wireGuardClientInterface  = "wg-tunnel-cli"
	wireGuardClient2Interface = "wg-tun-cli2"
	wireGuardServerAddress    = "10.250.0.254"
	wireGuardServerAddress2   = "10.251.0.254"
	wireGuardClientAddress    = "10.250.0.1"
	wireGuardClientAddress2   = "10.250.0.2"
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

	t.Run("NATForwarding", testLinuxWireGuardNAT)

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
	clientPrivate2, err := wgtypes.GeneratePrivateKey()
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
	device2, err := registry.CreateDevice("integration-user", "integration-client-2", clientPrivate2.PublicKey().String())
	if err != nil {
		t.Fatal(err)
	}
	if device2.Address4 != wireGuardClientAddress2 {
		t.Fatalf("unexpected second client address %q", device2.Address4)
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
		Addresses:      []string{wireGuardServerAddress + "/24", wireGuardServerAddress2 + "/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = serverBackend.Close() }()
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
		"TUNNEL_WG_CLIENT2_PRIVATE_KEY="+clientPrivate2.String(),
		"TUNNEL_WG_CLIENT2_ADDRESS="+device2.Address4,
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
	expectedPeers := map[string]bool{
		clientPrivate.PublicKey().String():  false,
		clientPrivate2.PublicKey().String(): false,
	}
	for _, peer := range stats {
		if _, expected := expectedPeers[peer.PublicKey]; !expected {
			continue
		}
		if peer.LastHandshake.IsZero() || peer.ReceiveBytes == 0 || peer.TransmitBytes == 0 {
			t.Fatalf("WireGuard peer did not transfer packets in both directions: %+v", peer)
		}
		expectedPeers[peer.PublicKey] = true
		t.Logf("WireGuard peer=%s handshake=%s received=%d sent=%d",
			peer.PublicKey, peer.LastHandshake.UTC().Format(time.RFC3339), peer.ReceiveBytes, peer.TransmitBytes)
	}
	for publicKey, seen := range expectedPeers {
		if !seen {
			t.Fatalf("server did not report simultaneous peer %s: %+v", publicKey, stats)
		}
	}

	// Simulate a service restart: restore the durable registry and rebuild the
	// kernel interface from the same state, then verify both peers are present.
	if err := serverBackend.Close(); err != nil {
		t.Fatalf("close WireGuard backend before restart: %v", err)
	}
	restoredRegistry, err := wireguard.NewRegistry(statePath, "10.250.0.0/24", "")
	if err != nil {
		t.Fatalf("restore WireGuard registry after restart: %v", err)
	}
	serverBackend, err = wireguard.NewBackend(wireguard.BackendConfig{
		InterfaceName:  wireGuardServerInterface,
		PrivateKeyPath: privatePath,
		ListenPort:     listenPort,
		Addresses:      []string{wireGuardServerAddress + "/24", wireGuardServerAddress2 + "/24"},
	})
	if err != nil {
		t.Fatalf("recreate WireGuard backend after restart: %v", err)
	}
	if err := serverBackend.Sync(restoredRegistry.Snapshot()); err != nil {
		t.Fatalf("restore peers after restart: %v", err)
	}
	peers := requireWireGuardCommand(t, "wg", "show", wireGuardServerInterface, "peers")
	if !strings.Contains(peers, clientPrivate.PublicKey().String()) ||
		!strings.Contains(peers, clientPrivate2.PublicKey().String()) {
		t.Fatalf("server restart did not restore both peers: %q", peers)
	}

	if err := restoredRegistry.Revoke("integration-client-2"); err != nil {
		t.Fatalf("revoke second WireGuard peer: %v", err)
	}
	if err := serverBackend.Sync(restoredRegistry.Snapshot()); err != nil {
		t.Fatalf("sync revoked WireGuard peer: %v", err)
	}
	peers = requireWireGuardCommand(t, "wg", "show", wireGuardServerInterface, "peers")
	if strings.Contains(peers, clientPrivate2.PublicKey().String()) ||
		!strings.Contains(peers, clientPrivate.PublicKey().String()) {
		t.Fatalf("peer revocation did not preserve isolation: %q", peers)
	}
}

// TestLinuxWireGuardVPNClientNamespace is executed in a child process inside
// an isolated network namespace by TestLinuxWireGuardVPNBackend.
func TestLinuxWireGuardVPNClientNamespace(t *testing.T) {
	if os.Getenv("TUNNEL_WG_CLIENT_CHILD") != "1" {
		t.Skip("executed only inside the isolated WireGuard client namespace")
	}
	privateKey := os.Getenv("TUNNEL_WG_CLIENT_PRIVATE_KEY")
	privateKey2 := os.Getenv("TUNNEL_WG_CLIENT2_PRIVATE_KEY")
	serverKey := os.Getenv("TUNNEL_WG_SERVER_PUBLIC_KEY")
	endpoint := os.Getenv("TUNNEL_WG_SERVER_ENDPOINT")
	address := os.Getenv("TUNNEL_WG_CLIENT_ADDRESS")
	address2 := os.Getenv("TUNNEL_WG_CLIENT2_ADDRESS")
	if privateKey == "" || privateKey2 == "" || serverKey == "" || endpoint == "" ||
		address != wireGuardClientAddress || address2 != wireGuardClientAddress2 {
		t.Fatal("isolated WireGuard client test received incomplete configuration")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	backend1, err := wireguard.NewLinuxClientBackend(wireGuardClientInterface)
	if err != nil {
		t.Fatal(err)
	}
	defer backend1.Close()
	if err := backend1.Connect(ctx, wireguard.ClientConfig{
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
	route1, err := runWireGuardCommand("ip", "route", "get", wireGuardServerAddress)
	if err != nil || !strings.Contains(route1, "dev "+wireGuardClientInterface) {
		t.Fatalf("first peer route is incorrect: err=%v route=%q", err, route1)
	}
	ping1, err := exec.CommandContext(ctx, "ping", "-I", wireGuardClientInterface, "-c", "1", "-W", "5", wireGuardServerAddress).CombinedOutput()
	if err != nil {
		t.Fatalf("first peer VPN ping failed: %v\n%s", err, ping1)
	}

	backend2, err := wireguard.NewLinuxClientBackend(wireGuardClient2Interface)
	if err != nil {
		t.Fatal(err)
	}
	defer backend2.Close()
	if err := backend2.Connect(ctx, wireguard.ClientConfig{
		InterfaceName: wireGuardClient2Interface,
		PrivateKey:    privateKey2,
		ServerKey:     serverKey,
		Endpoint:      endpoint,
		AllowedIPs:    []string{wireGuardServerAddress2 + "/32"},
		Address4:      address2 + "/32",
		Keepalive:     time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	route2, err := runWireGuardCommand("ip", "route", "get", wireGuardServerAddress2)
	if err != nil || !strings.Contains(route2, "dev "+wireGuardClient2Interface) {
		t.Fatalf("second peer route is incorrect: err=%v route=%q", err, route2)
	}
	ping2, err := exec.CommandContext(ctx, "ping", "-I", wireGuardClient2Interface, "-c", "1", "-W", "5", wireGuardServerAddress2).CombinedOutput()
	if err != nil {
		t.Fatalf("second peer VPN ping failed: %v\n%s", err, ping2)
	}
	t.Logf("two simultaneous WireGuard peers passed: first=%s second=%s",
		strings.TrimSpace(string(ping1)), strings.TrimSpace(string(ping2)))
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
