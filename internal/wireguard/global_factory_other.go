//go:build !linux && !windows

package wireguard

import "errors"

func NewGlobalNetworkBackend(string, string, string) (NetworkBackend, error) {
	return nil, errors.New("global VPN routing is not implemented on this platform yet")
}
