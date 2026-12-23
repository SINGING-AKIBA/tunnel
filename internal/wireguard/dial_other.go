//go:build !linux && !windows && !darwin

package wireguard

import (
	"context"
	"errors"
	"net"
)

func NewInterfaceDialContext(string, ...string) (func(context.Context, string, string) (net.Conn, error), error) {
	return nil, errors.New("WireGuard interface-bound application proxy is only implemented on Linux")
}
