//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"
)

const linuxAppProxyRouteMetric = 50000

type linuxAppProxyRouteBackend struct {
	interfaceName string
}

func NewAppProxyRouteBackend(interfaceName string) (NetworkBackend, error) {
	if interfaceName == "" {
		return nil, errors.New("application proxy WireGuard interface is required")
	}
	if err := validateInterfaceName(interfaceName); err != nil {
		return nil, err
	}
	return &linuxAppProxyRouteBackend{interfaceName: interfaceName}, nil
}

func (b *linuxAppProxyRouteBackend) Apply(ctx context.Context, plan GlobalPlan) (NetworkSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if plan.InterfaceName != b.interfaceName {
		return nil, fmt.Errorf("application proxy plan interface %q does not match %q", plan.InterfaceName, b.interfaceName)
	}
	link, err := netlink.LinkByName(b.interfaceName)
	if err != nil {
		return nil, fmt.Errorf("find application proxy interface %q: %w", b.interfaceName, err)
	}
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       prefixIPNet(netip.MustParsePrefix("0.0.0.0/0")),
		Priority:  linuxAppProxyRouteMetric,
		Scope:     netlink.SCOPE_LINK,
	}
	if err := netlink.RouteAdd(route); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return nil, fmt.Errorf("application proxy route via %q already exists", b.interfaceName)
		}
		return nil, fmt.Errorf("add interface-scoped application proxy route: %w", err)
	}
	return &linuxAppProxyRouteSnapshot{route: route}, nil
}

type linuxAppProxyRouteSnapshot struct {
	route *netlink.Route
}

func (s *linuxAppProxyRouteSnapshot) Restore(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.route == nil {
		return nil
	}
	if err := netlink.RouteDel(s.route); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("remove application proxy route: %w", err)
	}
	s.route = nil
	return nil
}
