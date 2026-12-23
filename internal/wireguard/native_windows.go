//go:build windows

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func nativeDefaultInterfaceName() string { return "TunnelWG" }

func configureNativeInterface(ctx context.Context, name string, values []string) (func() error, error) {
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
			if err := waitWindowsIPv4(ctx, name, netip.MustParseAddr(addr)); err != nil {
				rollback()
				return nil, fmt.Errorf("等待 Wintun IPv4 地址可用: %w", err)
			}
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

// WireGuard 可通过物理网卡完成握手，而刚添加的隧道地址仍处于重复地址检测阶段。
// 在系统允许该 IPv4 用作源地址前，不启动代理，也不接管整机流量。
func waitWindowsIPv4(ctx context.Context, name string, addr netip.Addr) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		return err
	}
	return waitWindowsSource(ctx, func() (*winipcfg.MibUnicastIPAddressRow, error) {
		return luid.IPAddress(addr)
	})
}

func waitWindowsSource(ctx context.Context, read func() (*winipcfg.MibUnicastIPAddressRow, error)) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, err := read()
		if err == nil {
			switch row.DadState {
			case winipcfg.DadStatePreferred:
				if row.SkipAsSource {
					return errors.New("Wintun IPv4 地址不能用作源地址")
				}
				return nil
			case winipcfg.DadStateDuplicate:
				return errors.New("Wintun IPv4 地址冲突，请检查服务端地址池")
			case winipcfg.DadStateTentative:
				// 继续等待系统完成地址检测。
			default:
				return fmt.Errorf("Wintun IPv4 地址状态不可用 (%d)", row.DadState)
			}
		} else if !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
