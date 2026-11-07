//go:build !linux

package wireguard

import "fmt"

func NewLinuxClientBackend(string) (ClientBackend, error) {
	return nil, fmt.Errorf("%w: Linux kernel client backend is unavailable on this platform", ErrBackendUnavailable)
}
