//go:build windows

package wireguard

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

func configureNativeRoutes(name string, prefixes []netip.Prefix) (func() error, error) {
	if len(prefixes) == 0 {
		return func() error { return nil }, nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("find native Windows interface %q: %w", name, err)
	}
	var restores []func() error
	for _, prefix := range prefixes {
		if prefix.Addr().IsUnspecified() && prefix.Bits() == 0 {
			return nil, fmt.Errorf("native Windows backend does not install default routes; use the global policy backend")
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4() {
			mask := net.IPMask(prefix.Addr().AsSlice()[0:0]).String()
			ones := prefix.Bits()
			if ones < 0 || prefix.Addr().BitLen() != 32 {
				return nil, fmt.Errorf("native Windows IPv4 route %s has invalid prefix", prefix)
			}
			mask = net.IPv4Mask(byte(ones>>24), byte(ones>>16), byte(ones>>8), byte(ones)).String()
			destination := prefix.Addr().String()
			if err := exec.Command("route", "ADD", destination, "MASK", mask, "0.0.0.0", "IF", fmt.Sprint(iface.Index)).Run(); err != nil {
				return nil, fmt.Errorf("add native Windows route %s: %w", prefix, err)
			}
			restores = append(restores, func() error {
				return exec.Command("route", "DELETE", destination, "MASK", mask, "0.0.0.0", "IF", fmt.Sprint(iface.Index)).Run()
			})
			continue
		}
		destination := prefix.String()
		if err := exec.Command("route", "ADD", destination, "IF", fmt.Sprint(iface.Index)).Run(); err != nil {
			return nil, fmt.Errorf("add native Windows IPv6 route %s: %w", prefix, err)
		}
		restores = append(restores, func() error {
			return exec.Command("route", "DELETE", destination, "IF", fmt.Sprint(iface.Index)).Run()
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

var _ = strings.TrimSpace
