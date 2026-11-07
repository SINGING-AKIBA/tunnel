//go:build !linux

package wireguard

import "fmt"

type unsupportedBackend struct{}

func NewBackend(BackendConfig) (Backend, error) {
	return nil, fmt.Errorf("%w: Linux kernel backend is required on this build", ErrBackendUnavailable)
}

func (unsupportedBackend) Sync(State) error { return ErrBackendUnavailable }
func (unsupportedBackend) Close() error     { return nil }
