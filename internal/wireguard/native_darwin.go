//go:build darwin

package wireguard

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
)

func nativeDefaultInterfaceName() string { return "utun" }

func configureNativeInterface(_ context.Context, name string, values []string) (func() error, error) {
	var restores []func() error
	rollback := func() {
		for i := len(restores) - 1; i >= 0; i-- {
			_ = restores[i]()
		}
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		ip, network, err := net.ParseCIDR(value)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("parse native macOS address %q: %w", value, err)
		}
		if ip.To4() != nil {
			mask := net.IP(network.Mask).String()
			if err := exec.Command("ifconfig", name, "inet", ip.String(), ip.String(), "netmask", mask, "alias").Run(); err != nil {
				rollback()
				return nil, fmt.Errorf("assign IPv4 address %q: %w", value, err)
			}
			addr := ip.String()
			restores = append(restores, func() error {
				return exec.Command("ifconfig", name, "inet", addr, "-alias").Run()
			})
			continue
		}
		prefix, bits := network.Mask.Size()
		if bits != 128 {
			rollback()
			return nil, fmt.Errorf("native macOS IPv6 address %q has invalid prefix", value)
		}
		addr := fmt.Sprintf("%s/%d", ip, prefix)
		if err := exec.Command("ifconfig", name, "inet6", addr, "alias").Run(); err != nil {
			rollback()
			return nil, fmt.Errorf("assign IPv6 address %q: %w", value, err)
		}
		restores = append(restores, func() error {
			return exec.Command("ifconfig", name, "inet6", addr, "-alias").Run()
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
