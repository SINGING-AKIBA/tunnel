package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// UserspaceClientBackend 让应用代理的连接经内存网络栈进入 WireGuard。
// 只有 WireGuard 外层 UDP 套接字使用宿主网络，不创建系统网卡或路由。
type UserspaceClientBackend struct {
	mu      sync.Mutex
	engine  *device.Device
	network *netstack.Net
	session context.Context
	cancel  context.CancelFunc
	dials   sync.WaitGroup
	closed  bool
}

func NewUserspaceClientBackend() *UserspaceClientBackend {
	return &UserspaceClientBackend{}
}

func (b *UserspaceClientBackend) Connect(ctx context.Context, cfg ClientConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClientClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.engine != nil {
		return nil
	}
	var ips []netip.Addr
	for i, raw := range []string{cfg.Address4, cfg.Address6} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		ip := prefix.Addr()
		if err != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Is4() != (i == 0) {
			return fmt.Errorf("无效的 WireGuard 隧道地址 %q", raw)
		}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return errors.New("应用代理需要 WireGuard 隧道地址")
	}
	ipc, _, err := nativePeerConfig(ctx, cfg)
	if err != nil {
		return err
	}
	// 解析统一由应用代理处理，不启用网络栈自带的 DNS。
	tunnel, network, err := netstack.CreateNetTUN(ips, nil, defaultMTU)
	if err != nil {
		return fmt.Errorf("创建用户态 WireGuard 网络栈失败: %w", err)
	}
	engine, err := startWireGuardEngine(tunnel, ipc)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		engine.Close()
		return err
	}
	b.session, b.cancel = context.WithCancel(context.Background())
	b.engine, b.network = engine, network
	return nil
}

func (b *UserspaceClientBackend) Disconnect(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	b.stopLocked()
	return nil
}

// Close 兜底释放设备，即使前一次断开请求的上下文已取消。
func (b *UserspaceClientBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.stopLocked()
	return nil
}

func (b *UserspaceClientBackend) stopLocked() {
	if b.engine == nil {
		return
	}
	b.cancel()
	b.dials.Wait()
	b.engine.Close()
	b.engine, b.network, b.session, b.cancel = nil, nil, nil, nil
}

func (b *UserspaceClientBackend) PeerStats() ([]PeerStats, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.engine == nil {
		return nil, net.ErrClosed
	}
	ipc, err := b.engine.IpcGet()
	if err != nil {
		return nil, fmt.Errorf("读取用户态 WireGuard 统计失败: %w", err)
	}
	return parseNativePeerStats(ipc)
}

// DialContext 只接受数字地址，避免隧道 DNS 失败时触发本机解析。
// 断开时先取消尚未完成的拨号，避免连接请求拖延引擎关闭。
func (b *UserspaceClientBackend) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddrPort(address)
	if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return nil, &net.AddrError{Err: "用户态隧道需要 IP 地址和有效端口", Addr: address}
	}
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	switch network {
	case "tcp", "udp":
	case "tcp4", "udp4":
		if !addr.Addr().Is4() {
			return nil, &net.AddrError{Err: "需要 IPv4 地址", Addr: address}
		}
	case "tcp6", "udp6":
		if !addr.Addr().Is6() {
			return nil, &net.AddrError{Err: "需要 IPv6 地址", Addr: address}
		}
	default:
		return nil, net.UnknownNetworkError(network)
	}
	b.mu.Lock()
	stack, session := b.network, b.session
	if stack == nil {
		b.mu.Unlock()
		return nil, net.ErrClosed
	}
	b.dials.Add(1)
	b.mu.Unlock()
	defer b.dials.Done()
	if strings.HasPrefix(network, "udp") {
		conn, err := stack.DialUDPAddrPort(netip.AddrPort{}, addr)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(session, cancel)
	defer stop()
	defer cancel()
	conn, err := stack.DialContextTCPAddrPort(dialCtx, addr)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

var _ ClientBackend = (*UserspaceClientBackend)(nil)
var _ StatsBackend = (*UserspaceClientBackend)(nil)
