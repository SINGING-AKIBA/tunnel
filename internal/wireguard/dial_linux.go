//go:build linux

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

func NewInterfaceDialContext(interfaceName string) (func(context.Context, string, string) (net.Conn, error), error) {
	interfaceName = strings.TrimSpace(interfaceName)
	if interfaceName == "" {
		return nil, errors.New("WireGuard interface name is required for application proxy")
	}
	if strings.ContainsAny(interfaceName, " /\\\t\r\n\"'") {
		return nil, fmt.Errorf("invalid WireGuard interface name %q", interfaceName)
	}
	control := func(_, _ string, raw syscall.RawConn) error {
		var controlErr error
		if err := raw.Control(func(fd uintptr) {
			controlErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, interfaceName)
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
