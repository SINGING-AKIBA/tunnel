//go:build windows

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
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
	index := strconv.Itoa(iface.Index)
	args := []string{"ADD", "0.0.0.0", "MASK", "0.0.0.0", "0.0.0.0", "METRIC", "9999", "IF", index}
	if output, err := exec.CommandContext(ctx, "route", args...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("add interface-scoped application proxy route: %w: %s", err, output)
	}
	return &windowsAppProxyRouteSnapshot{index: index}, nil
}

type windowsAppProxyRouteSnapshot struct {
	index string
}

func (s *windowsAppProxyRouteSnapshot) Restore(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	args := []string{"DELETE", "0.0.0.0", "MASK", "0.0.0.0", "0.0.0.0", "IF", s.index}
	if output, err := exec.CommandContext(ctx, "route", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("remove interface-scoped application proxy route: %w: %s", err, output)
	}
	s.index = ""
	return nil
}
