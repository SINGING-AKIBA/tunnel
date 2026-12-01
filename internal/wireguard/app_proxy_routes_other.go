//go:build !linux && !windows && !darwin

package wireguard

import (
	"errors"
)

func NewAppProxyRouteBackend(string) (NetworkBackend, error) {
	return nil, errors.New("WireGuard application proxy routing is not supported on this platform")
}
