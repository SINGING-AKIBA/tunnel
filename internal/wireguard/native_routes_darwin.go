//go:build darwin

package wireguard

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
)

func configureNativeRoutes(name string, prefixes []netip.Prefix) (func() error, error) {
	var restores []func() error
	rollback := func() {
		for i := len(restores) - 1; i >= 0; i-- {
			_ = restores[i]()
		}
	}
	for _, prefix := range prefixes {
		if prefix.Addr().IsUnspecified() && prefix.Bits() == 0 {
			rollback()
			return nil, fmt.Errorf("native macOS backend does not install default routes; use the global policy backend")
		}
		prefix = prefix.Masked()
		var addArgs, delArgs []string
		if prefix.Addr().Is4() {
			ones := prefix.Bits()
			if ones < 0 || prefix.Addr().BitLen() != 32 {
				rollback()
				return nil, fmt.Errorf("native macOS IPv4 route %s has invalid prefix", prefix)
			}
			mask := net.IP(net.CIDRMask(ones, 32)).String()
			destination := prefix.Addr().String()
			addArgs = []string{"-n", "add", "-inet", "-net", destination, "-netmask", mask, "-interface", name}
			delArgs = []string{"-n", "delete", "-inet", "-net", destination, "-netmask", mask, "-interface", name}
		} else {
			destination := prefix.String()
			addArgs = []string{"-n", "add", "-inet6", destination, "-interface", name}
			delArgs = []string{"-n", "delete", "-inet6", destination, "-interface", name}
		}
		if err := exec.Command("route", addArgs...).Run(); err != nil {
			rollback()
			return nil, fmt.Errorf("add native macOS route %s: %w", prefix, err)
		}
		restores = append(restores, func() error {
			return exec.Command("route", delArgs...).Run()
		})
	}
	return func() error {
		var firstErr error
		for i := len(restores) - 1; i >= 0; i-- {
			if err := restores[i](); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}, nil
}
