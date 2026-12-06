//go:build windows

package wireguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	windowsIPProtocolIP   = 0
	windowsIPProtocolIPv6 = 41
	windowsIPUnicastIf    = 31
	windowsIPv6UnicastIf  = 31
)

func NewInterfaceDialContext(interfaceName string) (func(context.Context, string, string) (net.Conn, error), error) {
	interfaceName = strings.TrimSpace(interfaceName)
	if interfaceName == "" {
		return nil, errors.New("WireGuard interface name is required for application proxy")
	}
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("find WireGuard interface %q: %w", interfaceName, err)
	}
	control := func(network, _ string, raw syscall.RawConn) error {
		var controlErr error
		if err := raw.Control(func(fd uintptr) {
			level, option, index := windowsUnicastInterfaceOption(uint32(iface.Index), strings.HasSuffix(network, "6"))
			controlErr = windows.SetsockoptInt(windows.Handle(fd), level, option, index)
		}); err != nil {
			return err
		}
		return controlErr
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, Control: control}
	resolverDialer := &net.Dialer{Timeout: 15 * time.Second, Control: control}
	dialer.Resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, address string) (net.Conn, error) {
			return resolverDialer.DialContext(ctx, "udp4", address)
		},
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(network, "tcp") {
			network = "tcp4"
		} else if strings.HasPrefix(network, "udp") {
			network = "udp4"
		}
		return dialer.DialContext(ctx, network, address)
	}, nil
}

func windowsUnicastInterfaceOption(index uint32, ipv6 bool) (level, option, value int) {
	// Winsock reads IPv6 indexes in host order, but IP_UNICAST_IF requires
	// the bytes of the IPv4 index in network order. SetsockoptInt writes
	// its value to a native-endian C int.
	if ipv6 {
		return windowsIPProtocolIPv6, windowsIPv6UnicastIf, int(index)
	}
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], index)
	return windowsIPProtocolIP, windowsIPUnicastIf, int(binary.NativeEndian.Uint32(encoded[:]))
}
