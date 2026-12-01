//go:build darwin

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
)

type darwinAppProxyRouteBackend struct {
	interfaceName string
}

func NewAppProxyRouteBackend(interfaceName string) (NetworkBackend, error) {
	if interfaceName == "" {
		return nil, errors.New("application proxy WireGuard interface is required")
	}
	if err := validateInterfaceName(interfaceName); err != nil {
		return nil, err
	}
	return &darwinAppProxyRouteBackend{interfaceName: interfaceName}, nil
}

func (b *darwinAppProxyRouteBackend) Apply(ctx context.Context, plan GlobalPlan) (NetworkSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if plan.InterfaceName != b.interfaceName {
		return nil, fmt.Errorf("application proxy plan interface %q does not match %q", plan.InterfaceName, b.interfaceName)
	}
	args := []string{"-n", "add", "-inet", "default", "-interface", b.interfaceName, "-ifscope", b.interfaceName}
	if output, err := exec.CommandContext(ctx, "route", args...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("add interface-scoped application proxy route: %w: %s", err, output)
	}
	return &darwinAppProxyRouteSnapshot{interfaceName: b.interfaceName}, nil
}

type darwinAppProxyRouteSnapshot struct {
	interfaceName string
}

func (s *darwinAppProxyRouteSnapshot) Restore(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	args := []string{"-n", "delete", "-inet", "default", "-interface", s.interfaceName, "-ifscope", s.interfaceName}
	if output, err := exec.CommandContext(ctx, "route", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("remove interface-scoped application proxy route: %w: %s", err, output)
	}
	s.interfaceName = ""
	return nil
}
