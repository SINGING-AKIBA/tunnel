package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	proxyDNSTimeout  = 1500 * time.Millisecond
	proxyDNSCooldown = 30 * time.Second
)

type proxyDialFunc func(context.Context, string, string) (net.Conn, error)

// NewTunnelDialContext 为纯 IP 拨号器添加隧道内 DNS，不经过用户配置的直连规则。
func NewTunnelDialContext(servers []string, dial func(context.Context, string, string) (net.Conn, error)) (func(context.Context, string, string) (net.Conn, error), error) {
	return newProxyDialContext(servers, dial)
}

type proxyDNS struct {
	targets []string
	dial    proxyDialFunc
	now     func() time.Time

	mu      sync.Mutex
	retryAt map[string]time.Time
}

func proxyResolver(servers []string, dial proxyDialFunc) (*proxyDNS, error) {
	r := &proxyDNS{dial: dial, now: time.Now, retryAt: make(map[string]time.Time)}
	for _, raw := range servers {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
			return nil, fmt.Errorf("应用代理 DNS 必须为可用的 IPv4 地址: %q", raw)
		}
		target := netip.AddrPortFrom(ip, 53).String()
		if !slices.Contains(r.targets, target) {
			r.targets = append(r.targets, target)
		}
	}
	return r, nil
}

// 按配置顺序优先使用正常上游。若它们也失败，仍允许提前试回冷却中的上游。
func (r *proxyDNS) orderedTargets() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.retryAt) == 0 {
		return r.targets
	}
	now := r.now()
	var ready, cooling []string
	for _, target := range r.targets {
		if r.retryAt[target].After(now) {
			cooling = append(cooling, target)
		} else {
			ready = append(ready, target)
		}
	}
	return append(ready, cooling...)
}

// 同一次解析的 UDP 查询和截断后的 TCP 重试使用同一个隧道上游。
// Go 解析器内部会分离查询上下文，超时还需关闭正在等响应的连接。
func (r *proxyDNS) lookupServer(ctx context.Context, target, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, proxyDNSTimeout)
	defer cancel()
	// 单次 IPv4 查询只访问一个上游。拨号失败后不再按系统 DNS 列表重复拨同一地址。
	var dialErr error
	resolver := net.Resolver{
		PreferGo: true,
		Dial: func(_ context.Context, network, _ string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if dialErr != nil {
				return nil, dialErr
			}
			transport := "udp4"
			if strings.HasPrefix(network, "tcp") {
				transport = "tcp4"
			}
			conn, err := r.dial(ctx, transport, target)
			if err != nil {
				dialErr = err
				return nil, err
			}
			context.AfterFunc(ctx, func() { _ = conn.Close() })
			return conn, nil
		},
	}
	ips, err := resolver.LookupNetIP(ctx, "ip4", host)
	if err == nil && len(ips) == 0 {
		return nil, &net.DNSError{Err: "没有 IPv4 地址", Name: host, Server: target, IsNotFound: true}
	}
	return ips, err
}

func (r *proxyDNS) lookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	if len(r.targets) == 0 {
		return nil, &net.DNSError{Err: "未配置隧道 DNS", Name: host}
	}
	var last error
	for _, target := range r.orderedTargets() {
		ips, err := r.lookupServer(ctx, target, host)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// 域名不存在是正常答复，不应再发给其他 DNS。
		var dnsErr *net.DNSError
		answered := err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound)
		r.mu.Lock()
		if answered {
			delete(r.retryAt, target)
		} else {
			r.retryAt[target] = r.now().Add(proxyDNSCooldown)
		}
		r.mu.Unlock()
		if answered {
			return ips, err
		}
		last = err
	}
	return nil, last
}

// DNS 和目标连接共用绑定网卡的拨号器及总时限。只把解析后的地址交给拨号器，
// 避免隧道 DNS 失败时回落到系统解析器。
func newProxyDialContext(servers []string, dial proxyDialFunc) (proxyDialFunc, error) {
	return routedDialContext(servers, dial, nil)
}

func routedDialContext(servers []string, dial proxyDialFunc, rules *DirectRules) (proxyDialFunc, error) {
	r, err := proxyResolver(servers, dial)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if strings.HasPrefix(network, "tcp") {
			network = "tcp4"
		} else if strings.HasPrefix(network, "udp") {
			network = "udp4"
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return dial(ctx, network, address)
		}
		ips, err := r.lookupIPv4(ctx, host)
		if err != nil {
			return nil, err
		}
		deadline, _ := ctx.Deadline()
		var firstErr error
		for i, ip := range ips {
			// 为同一域名的其余 IPv4 地址保留连接时间。
			attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(ips)-i))
			// 目的地为已选公网段时直连，私网名必须显式指定，避免外部 DNS 把连接引向内网。
			connect := dial
			if rules != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && rules.ranges.Contains(ip) {
				connect = (&net.Dialer{}).DialContext
			}
			conn, err := connect(attempt, network, net.JoinHostPort(ip.String(), port))
			stop()
			if err == nil || ctx.Err() != nil {
				return conn, err
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		return nil, firstErr
	}, nil
}
