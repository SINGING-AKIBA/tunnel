//go:build darwin

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	darwinIPBoundIf   = 25
	darwinIPv6BoundIf = 125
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
			level, option := unix.IPPROTO_IP, darwinIPBoundIf
			if strings.HasSuffix(network, "6") {
				level, option = unix.IPPROTO_IPV6, darwinIPv6BoundIf
			}
			controlErr = unix.SetsockoptInt(int(fd), level, option, iface.Index)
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
