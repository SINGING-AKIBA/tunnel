//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

type LinuxGlobalBackend struct {
	routes        *LinuxRouteBackend
	resolver      *ResolverBackend
	killswitch    *LinuxKillSwitchManager
	interfaceName string
	endpoint      string
}

func NewLinuxGlobalBackend(interfaceName, endpoint, resolverPath string) (*LinuxGlobalBackend, error) {
	if interfaceName == "" || endpoint == "" || resolverPath == "" {
		return nil, errors.New("Linux global backend requires interface, endpoint and resolver path")
	}
	resolver, err := NewFileResolverBackend(resolverPath)
	if err != nil {
		return nil, err
	}
	return &LinuxGlobalBackend{
		routes:        NewLinuxRouteBackend(),
		resolver:      resolver,
		killswitch:    NewLinuxKillSwitchManager(),
		interfaceName: interfaceName,
		endpoint:      endpoint,
	}, nil
}

func NewLinuxGlobalBackendWithDependencies(interfaceName, endpoint string, routes *LinuxRouteBackend, resolver *ResolverBackend, killswitch *LinuxKillSwitchManager) (*LinuxGlobalBackend, error) {
	if routes == nil || resolver == nil || killswitch == nil {
		return nil, errors.New("Linux global backend dependencies are required")
	}
	return &LinuxGlobalBackend{routes: routes, resolver: resolver, killswitch: killswitch, interfaceName: interfaceName, endpoint: endpoint}, nil
}

func (b *LinuxGlobalBackend) Apply(ctx context.Context, plan GlobalPlan) (NetworkSnapshot, error) {
	if plan.InterfaceName != b.interfaceName {
		return nil, fmt.Errorf("global plan interface %q does not match backend %q", plan.InterfaceName, b.interfaceName)
	}
	if plan.Endpoint.String() != b.endpoint {
		return nil, fmt.Errorf("global plan endpoint %q does not match backend %q", plan.Endpoint, b.endpoint)
	}
	routeSnapshot, err := b.routes.ApplyRoutes(ctx, plan)
	if err != nil {
		return routeSnapshot, err
	}
	state := &linuxGlobalSnapshot{snapshots: []NetworkSnapshot{routeSnapshot}}
	rollback := func(cause error) (NetworkSnapshot, error) {
		if restoreErr := state.Restore(context.Background()); restoreErr != nil {
			return state, errors.Join(cause, restoreErr)
		}
		return nil, cause
	}
	resolverSnapshot, err := b.resolver.Apply(ctx, plan.DNSServers)
	if err != nil {
		return rollback(err)
	}
	state.snapshots = append(state.snapshots, resolverSnapshot)
	killSnapshot, err := b.killswitch.Apply(ctx, LinuxKillSwitchConfig{
		InterfaceName: b.interfaceName, Endpoint: b.endpoint, lan: plan.directLAN(plan.Control.Addr()),
	})
	if err != nil {
		return rollback(err)
	}
	state.snapshots = append(state.snapshots, killSnapshot)
	return state, nil
}

type linuxGlobalSnapshot struct {
	mu        sync.Mutex
	snapshots []NetworkSnapshot
}

func (s *linuxGlobalSnapshot) Restore(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	for i := len(s.snapshots) - 1; i >= 0; i-- {
		snapshot := s.snapshots[i]
		if snapshot == nil {
			continue
		}
		// A successful nft delete must not be repeated when another step fails.
		if err := snapshot.Restore(ctx); err == nil {
			s.snapshots[i] = nil
		} else if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func parseGlobalEndpoint(value string) (netip.AddrPort, error) {
	return netip.ParseAddrPort(value)
}
