//go:build windows

package wireguard

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// TestWindowsNativeRuntimePreflight checks the actual Wintun backend on an
// isolated Windows runner. A loopback UDP socket receives a real handshake
// initiation, but does not answer it: this is not a VPN handshake/E2E test.
func TestWindowsNativeRuntimePreflight(t *testing.T) {
	if os.Getenv("TUNNEL_REQUIRE_WINDOWS_NATIVE") != "1" {
		t.Skip("requires isolated elevated Windows runner with packaged wintun.dll")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("preflight: Windows process is not elevated")
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	clientKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("TunnelCI-%x", time.Now().UnixNano())
	backend, err := NewNativeClientBackend(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Errorf("preflight: close backend: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg := ClientConfig{
		InterfaceName: name,
		PrivateKey:    clientKey.String(),
		ServerKey:     serverKey.PublicKey().String(),
		Endpoint:      listener.LocalAddr().String(),
		AllowedIPs:    []string{"198.18.0.2/32"},
		Address4:      "198.18.0.1/32",
		Keepalive:     time.Second,
	}
	if err := backend.Connect(ctx, cfg); err != nil {
		t.Fatalf("preflight: create/configure native TUN: %v", err)
	}
	actualName := backend.InterfaceName()
	iface, err := net.InterfaceByName(actualName)
	if err != nil {
		t.Fatalf("preflight: find native interface: %v", err)
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		t.Fatal(err)
	}
	row, err := luid.IPAddress(netip.MustParsePrefix(cfg.Address4).Addr())
	if err != nil || row.DadState != winipcfg.DadStatePreferred || row.SkipAsSource {
		t.Fatalf("preflight: tunnel IPv4 source not ready on return from Connect: %v", err)
	}
	t.Log("preflight: native interface and address/route configuration succeeded")

	if err := listener.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 2048)
	n, _, err := listener.ReadFromUDP(packet)
	if err != nil {
		t.Fatalf("preflight: no WireGuard UDP initiation received: %v", err)
	}
	if n != 148 || binary.LittleEndian.Uint32(packet[:4]) != 1 {
		t.Fatalf("preflight: unexpected first UDP message (length %d)", n)
	}
	t.Log("preflight: real WireGuard initiation received; remote handshake NOT tested")

	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cleanupCancel()
	if err := backend.Disconnect(cleanupCtx); err != nil {
		t.Fatalf("preflight: disconnect/restore routes and addresses: %v", err)
	}
	t.Log("preflight: disconnect completed")
}
