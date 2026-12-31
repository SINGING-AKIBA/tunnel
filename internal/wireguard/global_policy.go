package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"

	"go4.org/netipx"
)

// Use the same IP packet size in the native tunnel and OS route backends.
const defaultMTU = 1420

// SupportsGlobalMode 同时供面板和连接入口判断平台能力，权限另行核验。
func SupportsGlobalMode() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "windows"
}

type IPv6Policy string

const (
	IPv6Blocked IPv6Policy = "blocked"
	IPv6Tunnel  IPv6Policy = "tunnel"
)

type GlobalPolicy struct {
	BypassLAN     bool
	TunnelIPs     []string
	Control       string
	InterfaceName string
	Endpoint      string
	IPv4Tunnel    bool
	IPv6          IPv6Policy
	DNSServers    []string
	KillSwitch    bool
	MTU           int
}

type RouteSpec struct {
	Prefix         netip.Prefix
	EndpointBypass bool
	Block          bool
}

type GlobalPlan struct {
	BypassLAN     bool
	TunnelIPs     []netip.Prefix
	Control       netip.AddrPort
	InterfaceName string
	Endpoint      netip.AddrPort
	Routes        []RouteSpec
	DNSServers    []netip.Addr
	KillSwitch    bool
	MTU           int
}

func BuildGlobalPlan(policy GlobalPolicy) (GlobalPlan, error) {
	name := strings.TrimSpace(policy.InterfaceName)
	if name == "" {
		return GlobalPlan{}, errors.New("global policy interface name is required")
	}
	if strings.ContainsAny(name, " /\\\t\r\n") {
		return GlobalPlan{}, fmt.Errorf("invalid global policy interface name %q", name)
	}
	endpoint, err := netip.ParseAddrPort(strings.TrimSpace(policy.Endpoint))
	if err != nil || !endpoint.IsValid() || endpoint.Port() == 0 {
		return GlobalPlan{}, fmt.Errorf("global policy endpoint must be an IP address and port: %q", policy.Endpoint)
	}
	if !policy.IPv4Tunnel {
		return GlobalPlan{}, errors.New("global policy requires IPv4 tunnel routing")
	}
	if !policy.KillSwitch {
		return GlobalPlan{}, errors.New("global policy requires kill switch")
	}
	ipv6 := policy.IPv6
	if ipv6 == "" {
		ipv6 = IPv6Blocked
	}
	if ipv6 != IPv6Blocked && ipv6 != IPv6Tunnel {
		return GlobalPlan{}, fmt.Errorf("unsupported IPv6 policy %q", ipv6)
	}
	mtu := policy.MTU
	if mtu == 0 {
		mtu = defaultMTU
	}
	if mtu < 1280 || mtu > 65535 {
		return GlobalPlan{}, fmt.Errorf("MTU %d is outside 1280-65535", mtu)
	}
	if len(policy.DNSServers) == 0 || len(policy.DNSServers) > 4 {
		return GlobalPlan{}, errors.New("global policy requires 1-4 DNS servers")
	}
	dns := make([]netip.Addr, 0, len(policy.DNSServers))
	for _, value := range policy.DNSServers {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || !address.IsValid() {
			return GlobalPlan{}, fmt.Errorf("invalid DNS server %q", value)
		}
		dns = append(dns, address)
	}
	var tunnelIPs []netip.Prefix
	var control netip.AddrPort
	if policy.BypassLAN {
		for _, value := range policy.TunnelIPs {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				addr, parseErr := netip.ParseAddr(value)
				if parseErr != nil {
					return GlobalPlan{}, fmt.Errorf("无效的隧道地址 %q", value)
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			// 客户端会额外追加 0.0.0.0/0，它只用于 WireGuard 的公网流量。
			if prefix.Addr().Is4() && prefix.Bits() > 0 {
				tunnelIPs = append(tunnelIPs, prefix.Masked())
			}
		}
		if policy.Control != "" {
			var err error
			control, err = netip.ParseAddrPort(policy.Control)
			// Windows 的全局后端会在安装策略之前解析尚未连接的域名。
			if runtime.GOOS != "windows" && (err != nil || control.Port() == 0) {
				return GlobalPlan{}, errors.New("请使用控制连接的实际地址和端口")
			}
		}
		for _, resolver := range dns {
			if resolver == endpoint.Addr() || resolver == control.Addr() {
				return GlobalPlan{}, errors.New("隧道 DNS 不能使用需直连的控制地址或 WireGuard 端点")
			}
		}
	}
	endpointPrefix := netip.PrefixFrom(endpoint.Addr(), endpoint.Addr().BitLen())
	routes := []RouteSpec{
		{Prefix: endpointPrefix, EndpointBypass: true},
		{Prefix: netip.MustParsePrefix("0.0.0.0/0")},
	}
	if ipv6 == IPv6Tunnel {
		routes = append(routes, RouteSpec{Prefix: netip.MustParsePrefix("::/0")})
	} else {
		routes = append(routes, RouteSpec{Prefix: netip.MustParsePrefix("::/0"), Block: true})
	}
	return GlobalPlan{
		BypassLAN:     policy.BypassLAN,
		TunnelIPs:     tunnelIPs,
		Control:       control,
		InterfaceName: name,
		Endpoint:      endpoint,
		Routes:        routes,
		DNSServers:    dns,
		KillSwitch:    true,
		MTU:           mtu,
	}, nil
}

// 只允许出站访问 RFC1918。控制地址、WireGuard 对端、隧道内网和 DNS
// 均不参与直连。Windows 和 Linux 的路由与断线保护必须使用相同范围。
func (p GlobalPlan) directLAN(control netip.Addr) []netip.Prefix {
	if !p.BypassLAN {
		return nil
	}
	var b netipx.IPSetBuilder
	for _, prefix := range lanIPv4 {
		b.AddPrefix(prefix)
	}
	for _, prefix := range p.TunnelIPs {
		b.RemovePrefix(prefix)
	}
	for _, dns := range p.DNSServers {
		b.Remove(dns)
	}
	b.Remove(p.Endpoint.Addr())
	if control.IsValid() {
		b.Remove(control)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil
	}
	return set.Prefixes()
}

// 非默认 AllowedIPs 和本机地址已由 WireGuard 网卡安装，避免重复添加。
func (p GlobalPlan) hasTunnelRoute(prefix netip.Prefix) bool {
	for _, route := range p.TunnelIPs {
		if route.Bits() <= prefix.Bits() && route.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

type NetworkSnapshot interface {
	Restore(context.Context) error
}

type NetworkBackend interface {
	// If setup fails and rollback is incomplete, return the remaining snapshot
	// alongside the error so the caller can retry Restore on the same interface.
	Apply(context.Context, GlobalPlan) (NetworkSnapshot, error)
}

type GlobalManager struct {
	mu       sync.Mutex
	backend  NetworkBackend
	snapshot NetworkSnapshot
}

func NewGlobalManager(backend NetworkBackend) (*GlobalManager, error) {
	if backend == nil {
		return nil, errors.New("global network backend is required")
	}
	return &GlobalManager{backend: backend}, nil
}

func (m *GlobalManager) Apply(ctx context.Context, plan GlobalPlan) error {
	_, err := m.apply(ctx, plan)
	return err
}

// apply reports whether this invocation installed a snapshot. A rejected
// second caller must never take ownership of another session's cleanup.
func (m *GlobalManager) apply(ctx context.Context, plan GlobalPlan) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snapshot != nil {
		return false, errors.New("global network policy is already applied")
	}
	snapshot, err := m.backend.Apply(ctx, plan)
	m.snapshot = snapshot
	return snapshot != nil, err
}

func (m *GlobalManager) Restore(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snapshot == nil {
		return nil
	}
	if err := m.snapshot.Restore(ctx); err != nil {
		return err
	}
	m.snapshot = nil
	return nil
}
