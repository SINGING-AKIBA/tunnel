//go:build windows

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"go4.org/netipx"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type windowsGlobalBackend struct {
	name, endpoint, control string
}

func NewGlobalNetworkBackend(name, endpoint, control string) (NetworkBackend, error) {
	if err := validateInterfaceName(name); err != nil {
		return nil, err
	}
	return &windowsGlobalBackend{name, endpoint, control}, nil
}

// 在 Wintun 上添加覆盖 IPv4 的互斥前缀，给控制连接和 WireGuard 端点留出原出口。
// 不修改物理网卡或其默认路由。例外 IP 上的其他出站连接由 WFP 拒绝。
func windowsGlobalPrefixes(p GlobalPlan, control netip.AddrPort) ([]netip.Prefix, error) {
	for _, remote := range []netip.AddrPort{p.Endpoint, control} {
		if !remote.Addr().Is4() || !remote.Addr().IsGlobalUnicast() || remote.Port() == 0 {
			return nil, errors.New("Windows 全局模式要求控制连接和 WireGuard 端点均使用有效 IPv4 地址")
		}
	}
	if !p.KillSwitch || len(p.Routes) != 3 || !p.Routes[0].EndpointBypass ||
		p.Routes[0].Prefix != netip.PrefixFrom(p.Endpoint.Addr(), 32) ||
		p.Routes[1].Prefix != netip.MustParsePrefix("0.0.0.0/0") || p.Routes[1].Block ||
		p.Routes[2].Prefix != netip.MustParsePrefix("::/0") || !p.Routes[2].Block {
		return nil, errors.New("Windows 全局模式要求启用 IPv4 隧道、IPv6 阻断和断线保护")
	}
	var builder netipx.IPSetBuilder
	builder.AddPrefix(p.Routes[1].Prefix)
	for _, skip := range []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"} {
		builder.RemovePrefix(netip.MustParsePrefix(skip))
	}
	for _, prefix := range p.directLAN(control.Addr()) {
		builder.RemovePrefix(prefix)
	}
	builder.Remove(p.Endpoint.Addr())
	builder.Remove(control.Addr())
	routes, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	if len(p.DNSServers) == 0 {
		return nil, errors.New("Windows 全局模式需要指定 DNS")
	}
	for _, dns := range p.DNSServers {
		if !routes.Contains(dns) {
			return nil, fmt.Errorf("DNS %s 不在 Windows 全局 IPv4 隧道范围内", dns)
		}
	}
	return routes.Prefixes(), nil
}

func (b *windowsGlobalBackend) Apply(ctx context.Context, p GlobalPlan) (NetworkSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.name != p.InterfaceName || b.endpoint != p.Endpoint.String() {
		return nil, errors.New("Windows 全局策略与当前 WireGuard 会话不一致")
	}
	control, err := netip.ParseAddrPort(b.control)
	if err != nil {
		resolved, resolveErr := ResolveNativeEndpoint(ctx, b.control)
		if resolveErr != nil {
			return nil, fmt.Errorf("解析控制端点失败: %w", resolveErr)
		}
		control, err = netip.ParseAddrPort(resolved)
		if err != nil {
			return nil, err
		}
	}
	prefixes, err := windowsGlobalPrefixes(p, control)
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(b.name)
	if err != nil {
		return nil, err
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		return nil, err
	}
	before, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("读取 Wintun 网卡参数: %w", err)
	}
	dns, err := luid.DNS()
	if err != nil {
		return nil, fmt.Errorf("读取 Wintun DNS: %w", err)
	}
	guid, err := luid.GUID()
	if err != nil {
		return nil, fmt.Errorf("读取 Wintun 标识: %w", err)
	}
	// 先安装断线保护，最后才撤销，防止切换路由期间从物理网卡泄漏。
	steps := []windowsStep{
		func() (func() error, error) { return protectWindowsTraffic(luid, p, control) },
		func() (func() error, error) {
			row := *before
			row.UseAutomaticMetric = false
			row.Metric = 0
			row.NLMTU = uint32(p.MTU)
			if err := row.Set(); err != nil {
				return nil, fmt.Errorf("设置 Wintun MTU 和路由优先级: %w", err)
			}
			return before.Set, nil
		},
	}
	for _, prefix := range prefixes {
		if p.hasTunnelRoute(prefix) {
			continue
		}
		steps = append(steps, func() (func() error, error) {
			next := netip.IPv4Unspecified()
			if err := luid.AddRoute(prefix, next, 0); err != nil {
				return nil, fmt.Errorf("添加 Wintun 路由 %s: %w", prefix, err)
			}
			return func() error { return luid.DeleteRoute(prefix, next) }, nil
		})
	}
	steps = append(steps, func() (func() error, error) {
		undo := func() error { return setWindowsIPv4DNS(*guid, dns) }
		if err := setWindowsIPv4DNS(*guid, p.DNSServers); err != nil {
			return undo, fmt.Errorf("设置 Wintun DNS: %w", err)
		}
		return undo, nil
	})
	return applyWindowsSteps(ctx, steps)
}

// 只设置当前网卡的 IPv4 名称服务器。LUID.SetDNS 还会清空搜索后缀。
func setWindowsIPv4DNS(guid windows.GUID, servers []netip.Addr) error {
	var addrs []string
	for _, addr := range servers {
		if v4 := addr.Unmap(); v4.Is4() {
			addrs = append(addrs, v4.String())
		}
	}
	value, err := windows.UTF16PtrFromString(strings.Join(addrs, ","))
	if err != nil {
		return err
	}
	return winipcfg.SetInterfaceDnsSettings(guid, &winipcfg.DnsInterfaceSettings{
		Version:    winipcfg.DnsInterfaceSettingsVersion1,
		Flags:      winipcfg.DnsInterfaceSettingsFlagNameserver,
		NameServer: value,
	})
}

// 部分生效后失败的步骤也要返回 undo，交给同一份快照回滚。
type windowsStep func() (undo func() error, err error)
type windowsGlobalSnapshot struct {
	mu   sync.Mutex
	undo []func() error
}

func applyWindowsSteps(ctx context.Context, steps []windowsStep) (NetworkSnapshot, error) {
	s := &windowsGlobalSnapshot{}
	rollback := func(cause error) (NetworkSnapshot, error) {
		if err := s.Restore(context.Background()); err != nil {
			return s, errors.Join(cause, fmt.Errorf("恢复 Windows 网络设置失败: %w", err))
		}
		return nil, cause
	}
	for _, step := range steps {
		if err := ctx.Err(); err != nil {
			return rollback(err)
		}
		undo, err := step()
		s.undo = append(s.undo, undo)
		if err != nil {
			return rollback(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return rollback(err)
	}
	return s, nil
}

// 即使 HTTP 操作已取消也必须收回当前会话拥有的规则。
func (s *windowsGlobalSnapshot) Restore(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for i := len(s.undo) - 1; i >= 0; i-- {
		undo := s.undo[i]
		if undo == nil {
			continue
		}
		// 网卡状态变化时可能出现瞬时错误。在解除 WFP 之前重试一次。
		err := undo()
		if i > 0 && err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			err = undo()
		}
		if err == nil || errors.Is(err, windows.ERROR_NOT_FOUND) {
			s.undo[i] = nil
		} else {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		s.undo = nil
	}
	return errors.Join(errs...)
}
