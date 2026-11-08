//go:build linux

package wireguard

import (
	"context"
	"errors"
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

type LinuxNetworkManager struct {
	forwarding *LinuxForwarding
	nat        *LinuxNATManager
}

func NewLinuxNetworkManager() *LinuxNetworkManager {
	return &LinuxNetworkManager{forwarding: NewLinuxForwarding(), nat: NewLinuxNATManager()}
}

func NewLinuxNetworkManagerWithDependencies(forwarding *LinuxForwarding, nat *LinuxNATManager) (*LinuxNetworkManager, error) {
	if forwarding == nil || nat == nil {
		return nil, errors.New("Linux network manager dependencies are required")
	}
	return &LinuxNetworkManager{forwarding: forwarding, nat: nat}, nil
}

func (m *LinuxNetworkManager) Apply(ctx context.Context, cfg LinuxNetworkConfig) (NetworkSnapshot, error) {
	if !cfg.EnableForwarding && !cfg.EnableNAT {
		return nil, errors.New("Linux network manager has no enabled operation")
	}
	var snapshots []NetworkSnapshot
	rollback := func() {
		for i := len(snapshots) - 1; i >= 0; i-- {
			_ = snapshots[i].Restore(context.Background())
		}
	}
	forwarding, err := m.forwarding.Apply(ctx, cfg.EnableIPv6)
	if err != nil {
		return nil, err
	}
	snapshots = append(snapshots, forwarding)
	if cfg.EnableNAT {
		nat, err := m.nat.Apply(ctx, LinuxNATConfig{WANInterface: cfg.WANInterface, WireGuardInterface: cfg.WireGuardInterface, IPv4Network: cfg.IPv4Network, IPv6Network: cfg.IPv6Network, EnableIPv6: cfg.EnableIPv6})
		if err != nil {
			rollback()
			return nil, err
		}
		snapshots = append(snapshots, nat)
	}
	return &compositeSnapshot{snapshots: snapshots}, nil
}

type compositeSnapshot struct{ snapshots []NetworkSnapshot }

func (s *compositeSnapshot) Restore(ctx context.Context) error {
	var firstErr error
	for i := len(s.snapshots) - 1; i >= 0; i-- {
		if err := s.snapshots[i].Restore(ctx); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("restore Linux network state: %w", err)
		}
	}
	return firstErr
}
