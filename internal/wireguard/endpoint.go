package wireguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// ResolveNativeEndpoint 只解析一次。WireGuard 引擎和全局路由必须使用同一个数字地址。
func ResolveNativeEndpoint(ctx context.Context, endpoint string) (string, error) {
	host, service, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil || host == "" {
		return "", fmt.Errorf("invalid WireGuard endpoint %q", endpoint)
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil || port == 0 {
		return "", fmt.Errorf("invalid WireGuard endpoint port %q", service)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", fmt.Errorf("resolve WireGuard endpoint: %w", err)
	}
	var selected netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if !selected.IsValid() || ip.Is4() {
			selected = ip
		}
		if ip.Is4() {
			break
		}
	}
	if !selected.IsValid() {
		return "", fmt.Errorf("no usable address for WireGuard endpoint %q", host)
	}
	return netip.AddrPortFrom(selected, uint16(port)).String(), nil
}
