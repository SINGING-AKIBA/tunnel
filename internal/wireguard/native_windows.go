//go:build windows

package wireguard

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

func nativeDefaultInterfaceName() string { return "TunnelWG" }

func configureNativeInterface(name string, values []string) (func() error, error) {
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
			return nil, fmt.Errorf("parse native Windows address %q: %w", value, err)
		}
		if ip.To4() != nil {
			mask := net.IP(network.Mask).String()
			if err := exec.Command("netsh", "interface", "ipv4", "add", "address",
				"name="+name, "address="+ip.String(), "mask="+mask).Run(); err != nil {
				rollback()
				return nil, fmt.Errorf("assign IPv4 address %q: %w", value, err)
			}
			addr := ip.String()
			restores = append(restores, func() error {
				return exec.Command("netsh", "interface", "ipv4", "delete", "address",
					"name="+name, "address="+addr).Run()
			})
			continue
		}
		prefix, bits := network.Mask.Size()
		if bits != 128 {
			rollback()
			return nil, fmt.Errorf("native Windows IPv6 address %q has invalid prefix", value)
		}
		if err := exec.Command("netsh", "interface", "ipv6", "add", "address",
			"interface="+name, "address="+fmt.Sprintf("%s/%d", ip, prefix)).Run(); err != nil {
			rollback()
			return nil, fmt.Errorf("assign IPv6 address %q: %w", value, err)
		}
		addr := fmt.Sprintf("%s/%d", ip, prefix)
		restores = append(restores, func() error {
			return exec.Command("netsh", "interface", "ipv6", "delete", "address",
				"interface="+name, "address="+addr).Run()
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
