//go:build linux

package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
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
	wireGuardEgressAddress = "198.51.100.2"
	wireGuardEgressHTTPPort = 8080
	wireGuardEgressDNSPort  = 53
)

func TestLinuxWireGuardVPNEgressNATAndDNS(t *testing.T) {
	if os.Getenv("TUNNEL_REQUIRE_WIREGUARD") != "1" {
		t.Skip("set TUNNEL_REQUIRE_WIREGUARD=1 to run privileged VPN egress integration")
	}
	for _, binary := range []string{"id", "ip", "wg", "nft"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Fatalf("WireGuard egress integration prerequisite %q is unavailable: %v", binary, err)
		}
	}
	uid, err := exec.Command("id", "-u").Output()
	if err != nil || strings.TrimSpace(string(uid)) != "0" {
		t.Skip("WireGuard egress integration requires root and CAP_NET_ADMIN")
	}

	suffix := strconv.Itoa(os.Getpid() % 100000)
	wanNamespace := "twgwan" + suffix
	wanInterface := "twan" + suffix
	wanPeerInterface := "twp" + suffix
	serverInterface := "wgs" + suffix
	clientInterface := "wgc" + suffix

	requireWireGuardCommand(t, "ip", "netns", "add", wanNamespace)
	t.Cleanup(func() { _, _ = runWireGuardCommand("ip", "netns", "del", wanNamespace) })
	requireWireGuardCommand(t, "ip", "link", "add", wanInterface, "type", "veth", "peer", "name", wanPeerInterface)
	t.Cleanup(func() { _, _ = runWireGuardCommand("ip", "link", "del", "dev", wanInterface) })
	requireWireGuardCommand(t, "ip", "link", "set", wanPeerInterface, "netns", wanNamespace)
	requireWireGuardCommand(t, "ip", "addr", "add", "198.51.100.1/30", "dev", wanInterface)
	requireWireGuardCommand(t, "ip", "link", "set", "up", "dev", wanInterface)
	requireWireGuardCommand(t, "ip", "netns", "exec", wanNamespace, "ip", "addr", "add", wireGuardEgressAddress+"/30", "dev", wanPeerInterface)
	requireWireGuardCommand(t, "ip", "netns", "exec", wanNamespace, "ip", "link", "set", "up", "dev", wanPeerInterface)
	requireWireGuardCommand(t, "ip", "netns", "exec", wanNamespace, "ip", "link", "set", "up", "dev", "lo")

	child := exec.Command("ip", "netns", "exec", wanNamespace, os.Args[0], "-test.run=^TestWireGuardWANNamespaceService$")
	child.Env = append(os.Environ(), "TUNNEL_WG_WAN_CHILD=1")
	var childOutput bytes.Buffer
	child.Stdout, child.Stderr = &childOutput, &childOutput
	if err := child.Start(); err != nil {
		t.Fatalf("start WAN namespace test service: %v", err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	if err := waitForTCPService(wireGuardEgressAddress+":"+strconv.Itoa(wireGuardEgressHTTPPort), 5*time.Second); err != nil {
		t.Fatalf("WAN namespace test service did not start: %v; output=%s", err, childOutput.String())
	}

	serverPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	listenPort := freeUDPRemotePort(t)
	privatePath := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(privatePath, []byte(serverPrivate.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := wireguard.NewRegistry(filepath.Join(t.TempDir(), "registry.json"), "10.252.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	device, err := registry.CreateDevice("egress-user", "egress-client", clientPrivate.PublicKey().String())
	if err != nil {
		t.Fatal(err)
	}

	serverBackend, err := wireguard.NewBackend(wireguard.BackendConfig{
		InterfaceName: serverInterface,
		PrivateKeyPath: privatePath,
		ListenPort: listenPort,
		Addresses: []string{"10.252.0.254/24"},
	})
	if err != nil {
		t.Fatalf("create WireGuard server backend: %v", err)
	}
	defer serverBackend.Close()
	if err := serverBackend.Sync(registry.Snapshot()); err != nil {
		t.Fatalf("configure WireGuard server peer: %v", err)
	}

	networkSnapshot, err := wireguard.NewLinuxNetworkManager().Apply(context.Background(), wireguard.LinuxNetworkConfig{
		WANInterface: wanInterface, WireGuardInterface: serverInterface,
		IPv4Network: "10.252.0.0/24", EnableForwarding: true, EnableNAT: true,
	})
	if err != nil {
		t.Fatalf("enable forwarding and NAT: %v", err)
	}
	defer networkSnapshot.Restore(context.Background())

	clientBackend, err := wireguard.NewLinuxClientBackend(clientInterface)
	if err != nil {
		t.Fatal(err)
	}
	defer clientBackend.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := clientBackend.Connect(ctx, wireguard.ClientConfig{
		InterfaceName: clientInterface,
		PrivateKey: clientPrivate.String(),
		ServerKey: serverPrivate.PublicKey().String(),
		Endpoint: net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)),
		AllowedIPs: []string{wireGuardEgressAddress + "/32"},
		Address4: device.Address4 + "/32",
		Keepalive: time.Second,
	}); err != nil {
		t.Fatalf("connect WireGuard client: %v", err)
	}

	route := requireWireGuardCommand(t, "ip", "route", "get", wireGuardEgressAddress)
	if !strings.Contains(route, "dev "+clientInterface) {
		t.Fatalf("egress target is not routed through WireGuard: %q", route)
	}
	waitForPeerHandshake(t, serverBackend, clientPrivate.PublicKey().String(), 10*time.Second)

	httpClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := httpClient.Get("http://" + wireGuardEgressAddress + ":" + strconv.Itoa(wireGuardEgressHTTPPort) + "/health")
	if err != nil {
		t.Fatalf("HTTP request did not traverse WireGuard NAT: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if response.StatusCode != http.StatusOK || string(body) != "wireguard-egress-ok" {
		t.Fatalf("unexpected NAT HTTP response: status=%d body=%q", response.StatusCode, body)
	}

	query := buildWireGuardDNSQuery("vpn.test")
	udp, err := net.DialTimeout("udp", wireGuardEgressAddress+":"+strconv.Itoa(wireGuardEgressDNSPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial DNS upstream through WireGuard: %v", err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := udp.Write(query); err != nil {
		t.Fatalf("send DNS query through WireGuard: %v", err)
	}
	answer := make([]byte, 512)
	n, err := udp.Read(answer)
	if err != nil {
		t.Fatalf("read DNS answer through WireGuard: %v", err)
	}
	answer = answer[:n]
	if len(answer) < 4 || answer[0] != query[0] || answer[1] != query[1] ||
		!bytes.Equal(answer[len(answer)-4:], []byte{203, 0, 113, 77}) {
		t.Fatalf("unexpected DNS answer through WireGuard: %x", answer)
	}
}

func TestWireGuardWANNamespaceService(t *testing.T) {
	if os.Getenv("TUNNEL_WG_WAN_CHILD") != "1" {
		t.Skip("executed only inside the isolated WAN namespace")
	}
	httpListener, err := net.Listen("tcp", wireGuardEgressAddress+":"+strconv.Itoa(wireGuardEgressHTTPPort))
	if err != nil {
		t.Fatal(err)
	}
	defer httpListener.Close()
	dnsListener, err := net.ListenPacket("udp", wireGuardEgressAddress+":"+strconv.Itoa(wireGuardEgressDNSPort))
	if err != nil {
		t.Fatal(err)
	}
	defer dnsListener.Close()

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "wireguard-egress-ok")
	})}
	go func() { _ = server.Serve(httpListener) }()
	go func() {
		buffer := make([]byte, 512)
		for {
			n, addr, err := dnsListener.ReadFrom(buffer)
			if err != nil {
				return
			}
			answer := buildWireGuardDNSResponse(buffer[:n])
			if len(answer) > 0 {
				_, _ = dnsListener.WriteTo(answer, addr)
			}
		}
	}()
	select {}
}

func waitForTCPService(address string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("connect %s: %w", address, lastErr)
}

func waitForPeerHandshake(t *testing.T, backend wireguard.Backend, publicKey string, timeout time.Duration) {
	t.Helper()
	statsBackend, ok := backend.(wireguard.StatsBackend)
	if !ok {
		t.Fatal("WireGuard backend does not expose peer statistics")
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		stats, err := statsBackend.PeerStats()
		if err == nil {
			for _, peer := range stats {
				if peer.PublicKey == publicKey && !peer.LastHandshake.IsZero() {
					return
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("WireGuard peer %s did not complete a handshake", publicKey)
}

func buildWireGuardDNSQuery(name string) []byte {
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range strings.Split(name, ".") {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, 0, 1, 0, 1)
	return query
}

func buildWireGuardDNSResponse(query []byte) []byte {
	if len(query) < 17 {
		return nil
	}
	position := 12
	for position < len(query) {
		length := int(query[position])
		position++
		if length == 0 {
			break
		}
		if length > 63 || position+length > len(query) {
			return nil
		}
		position += length
	}
	position += 4
	if position > len(query) {
		return nil
	}
	response := append([]byte(nil), query[:position]...)
	response[2] |= 0x80
	response[3] |= 0x80
	response[6], response[7] = 0, 1
	answer := []byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x04, 203, 0, 113, 77}
	return append(response, answer...)
}
