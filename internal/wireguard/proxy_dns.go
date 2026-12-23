package wireguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
)

// 只使用明确配置的 IPv4 DNS，上游请求与业务流量共用绑定网卡的拨号器。
// Go 解析器在响应被截断时会重试 TCP，因此不能固定使用 UDP。
func proxyResolver(servers []string, dial func(context.Context, string, string) (net.Conn, error)) (*net.Resolver, error) {
	var targets []string
	for _, raw := range servers {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
			return nil, fmt.Errorf("应用代理 DNS 必须为可用的 IPv4 地址: %q", raw)
		}
		targets = append(targets, netip.AddrPortFrom(ip, 53).String())
	}
	var next atomic.Uint64
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if len(targets) > 0 {
				address = targets[(next.Add(1)-1)%uint64(len(targets))]
			}
			transport := "udp4"
			if strings.HasPrefix(network, "tcp") {
				transport = "tcp4"
			}
			return dial(ctx, transport, address)
		},
	}, nil
}
