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
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	dialer.Control = func(_, _ string, raw syscall.RawConn) error {
		var controlErr error
		if err := raw.Control(func(fd uintptr) {
			controlErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, interfaceName)
		}); err != nil {
			return err
		}
		return controlErr
	}
	return dialer.DialContext, nil
}
