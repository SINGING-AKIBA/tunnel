//go:build windows

package wireguard

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestWindowsUnicastInterfaceByteOrder(t *testing.T) {
	const index = 0x102
	level, option, value := windowsUnicastInterfaceOption(index, false)
	var payload [4]byte
	binary.NativeEndian.PutUint32(payload[:], uint32(value))
	if level != windowsIPProtocolIP || option != windowsIPUnicastIf || payload != ([4]byte{0, 0, 1, 2}) {
		t.Fatalf("IPv4 binds with level=%d option=%d bytes=%x, want network-order interface index", level, option, payload)
	}
	level, option, value = windowsUnicastInterfaceOption(index, true)
	if level != windowsIPProtocolIPv6 || option != windowsIPv6UnicastIf || value != index {
		t.Fatalf("IPv6 binds with level=%d option=%d value=%d, want host-order interface index", level, option, value)
	}
}

func TestWindowsInterfaceDialContextBindsIPv4(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var name string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range addrs {
			if ip, _, err := net.ParseCIDR(addr.String()); err == nil && ip.Equal(net.IPv4(127, 0, 0, 1)) {
				name = iface.Name
				break
			}
		}
	}
	if name == "" {
		t.Fatal("could not find the IPv4 loopback interface")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dial, err := NewInterfaceDialContext(name)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("IPv4 interface-bound Winsock connection failed: %v", err)
	}
	defer conn.Close()
}
