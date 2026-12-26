//go:build darwin

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	darwinIPBoundIf   = 25
	darwinIPv6BoundIf = 125
)

func NewInterfaceDialContext(interfaceName string, dnsServers ...string) (func(context.Context, string, string) (net.Conn, error), error) {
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
	dialer := &net.Dialer{Control: control}
	return newProxyDialContext(dnsServers, dialer.DialContext)
}
