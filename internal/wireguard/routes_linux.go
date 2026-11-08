//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/vishvananda/netlink"
)

type LinuxRouteBackend struct {
	mu sync.Mutex
}

func NewLinuxRouteBackend() *LinuxRouteBackend {
	return &LinuxRouteBackend{}
}

// ApplyRoutes changes only kernel routes. DNS and Kill Switch are intentionally
// separate backends and must be composed before enabling global mode.
func (b *LinuxRouteBackend) ApplyRoutes(ctx context.Context, plan GlobalPlan) (NetworkSnapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	link, err := netlink.LinkByName(plan.InterfaceName)
	if err != nil {
		return nil, fmt.Errorf("find global route interface %q: %w", plan.InterfaceName, err)
	}
	added := make([]netlink.Route, 0, len(plan.Routes))
	for _, spec := range plan.Routes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		route, err := routeForSpec(link.Attrs().Index, plan.Endpoint, spec)
		if err != nil {
			return nil, err
		}
		if err := netlink.RouteAdd(&route); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				continue
			}
			return nil, fmt.Errorf("add global route %s: %w", spec.Prefix, err)
		}
		added = append(added, route)
	}
	return &linuxRouteSnapshot{routes: added}, nil
}

type linuxRouteSnapshot struct {
	routes []netlink.Route
}

func (s *linuxRouteSnapshot) Restore(ctx context.Context) error {
	for i := len(s.routes) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := netlink.RouteDel(&s.routes[i]); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
	}
	return nil
}

func routeForSpec(linkIndex int, endpoint netip.AddrPort, spec RouteSpec) (netlink.Route, error) {
	if !spec.Prefix.IsValid() {
		return netlink.Route{}, errors.New("invalid route prefix")
	}
	if spec.EndpointBypass {
		return endpointBypassRoute(endpoint)
	}
	ipNet := prefixIPNet(spec.Prefix)
	route := netlink.Route{Dst: ipNet, Priority: 50}
	if spec.Block {
		route.Type = syscall.RTN_BLACKHOLE
		return route, nil
	}
	route.LinkIndex = linkIndex
	return route, nil
}

func endpointBypassRoute(endpoint netip.AddrPort) (netlink.Route, error) {
	ip := endpoint.Addr()
	if !ip.IsValid() {
		return netlink.Route{}, errors.New("invalid endpoint address")
	}
	routes, err := netlink.RouteGet(net.IP(ip.AsSlice()))
	if err != nil {
		return netlink.Route{}, fmt.Errorf("find endpoint route for %s: %w", endpoint, err)
	}
	if len(routes) == 0 {
		return netlink.Route{}, fmt.Errorf("no route to WireGuard endpoint %s", endpoint)
	}
	route := routes[0]
	prefix := netip.PrefixFrom(ip, ip.BitLen())
	route.Dst = prefixIPNet(prefix)
	route.Priority = 10
	return route, nil
}

func prefixIPNet(prefix netip.Prefix) *net.IPNet {
	ip := prefix.Addr()
	if ip.Is4() {
		return &net.IPNet{IP: net.IPv4(ip.As4()[0], ip.As4()[1], ip.As4()[2], ip.As4()[3]), Mask: net.CIDRMask(prefix.Bits(), 32)}
	}
	bytes := ip.As16()
	return &net.IPNet{IP: net.IP(bytes[:]), Mask: net.CIDRMask(prefix.Bits(), 128)}
}
