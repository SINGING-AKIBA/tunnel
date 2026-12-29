//go:build windows

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type windowsAppProxyRouteBackend struct {
	interfaceName string
}

func NewAppProxyRouteBackend(interfaceName string) (NetworkBackend, error) {
	if interfaceName == "" {
		return nil, errors.New("application proxy WireGuard interface is required")
	}
	if err := validateInterfaceName(interfaceName); err != nil {
		return nil, err
	}
	return &windowsAppProxyRouteBackend{interfaceName: interfaceName}, nil
}

func (b *windowsAppProxyRouteBackend) Apply(ctx context.Context, plan GlobalPlan) (NetworkSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if plan.InterfaceName != b.interfaceName {
		return nil, fmt.Errorf("application proxy plan interface %q does not match %q", plan.InterfaceName, b.interfaceName)
	}
	iface, err := net.InterfaceByName(b.interfaceName)
	if err != nil {
		return nil, fmt.Errorf("find application proxy interface %q: %w", b.interfaceName, err)
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		return nil, fmt.Errorf("find application proxy interface ID: %w", err)
	}
	return applyWindowsSteps(ctx, []windowsStep{
		appProxyMTUStep(func() (*winipcfg.MibIPInterfaceRow, error) {
			return luid.IPInterface(windows.AF_INET)
		}, (*winipcfg.MibIPInterfaceRow).Set),
		func() (func() error, error) {
			// Keep the low-priority route scoped to the same Wintun LUID
			// during installation and cleanup, even if indexes get reused.
			next := netip.IPv4Unspecified()
			prefix := netip.PrefixFrom(next, 0)
			if err := luid.AddRoute(prefix, next, 9999); err != nil {
				return nil, fmt.Errorf("add interface-scoped application proxy route: %w", err)
			}
			return func() error { return luid.DeleteRoute(prefix, next) }, nil
		},
	})
}

// The MTU passed to tun.CreateTUN limits the userspace device but Windows
// can still report 65535 to TCP. This can stall TLS after a valid handshake.
func appProxyMTUStep(read func() (*winipcfg.MibIPInterfaceRow, error), write func(*winipcfg.MibIPInterfaceRow) error) windowsStep {
	return func() (func() error, error) {
		row, err := read()
		if err != nil {
			return nil, fmt.Errorf("read application proxy IPv4 MTU: %w", err)
		}
		before := row.NLMTU
		if before > 0 && before <= defaultMTU {
			return nil, nil
		}
		row.NLMTU = defaultMTU
		if err = write(row); err != nil {
			return nil, fmt.Errorf("set application proxy IPv4 MTU: %w", err)
		}
		return func() error {
			// Preserve newer administrator changes, including metrics.
			current, err := read()
			if err != nil {
				return err
			}
			if current.NLMTU != defaultMTU {
				return nil
			}
			current.NLMTU = before
			return write(current)
		}, nil
	}
}
