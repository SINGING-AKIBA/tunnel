//go:build !linux

package wireguard

import (
	"context"
	"fmt"
)

type LinuxNetworkConfig struct {
	WANInterface       string
	WireGuardInterface string
	IPv4Network        string
	IPv6Network        string
	EnableForwarding   bool
	EnableNAT          bool
	EnableIPv6         bool
}

type LinuxNetworkManager struct{}

func NewLinuxNetworkManager() *LinuxNetworkManager { return &LinuxNetworkManager{} }

func (*LinuxNetworkManager) Apply(context.Context, LinuxNetworkConfig) (NetworkSnapshot, error) {
	return nil, fmt.Errorf("%w: Linux forwarding and NAT backend is unavailable", ErrBackendUnavailable)
}
