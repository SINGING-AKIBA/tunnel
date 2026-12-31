package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/systemproxy"
	"tunnel/internal/util"
	"tunnel/internal/wireguard"
)

type tunnelDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

var errProxySettings = errors.New("代理配置无效")

func validateProxySettings(cfg config.ClientConfig) (*wireguard.DirectRules, error) {
	socks, web := wireGuardProxyAddresses(cfg)
	for _, addr := range []string{socks, web} {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || ap.Addr() != netip.MustParseAddr("127.0.0.1") || ap.Port() == 0 || ap.String() != addr {
			return nil, fmt.Errorf("%w，请使用 127.0.0.1 和 1 到 65535 的本地端口", errProxySettings)
		}
		if int(ap.Port()) == cfg.DashboardPort {
			return nil, fmt.Errorf("%w，代理与面板端口冲突", errProxySettings)
		}
	}
	p := cfg.WireGuardProxyPolicy
	if p.System != "" && p.System != "auto" && p.System != "pac" {
		return nil, fmt.Errorf("%w，请检查系统代理模式", errProxySettings)
	}
	if len(p.CNIPv4) > 384*1024 {
		return nil, fmt.Errorf("%w，地区规则过大", errProxySettings)
	}
	for _, item := range strings.Fields(p.CNIPv4) {
		prefix, e := netip.ParsePrefix(item)
		if e != nil || !prefix.Addr().Is4() || prefix.Bits() < 8 || prefix.Addr().IsPrivate() || !prefix.Addr().IsGlobalUnicast() {
			return nil, fmt.Errorf("%w，地区地址段无效", errProxySettings)
		}
	}
	d, err := wireguard.ParseDirectRules(p.BypassLAN, p.Direct+"\n"+p.CNIPv4)
	if err != nil {
		return nil, fmt.Errorf("%w，%v", errProxySettings, err)
	}
	return d, nil
}

// 仅允许下一次匹配的连接临时替换已有的系统代理。确认不随配置写盘。
type proxyConsent struct {
	mode, target string
	until        time.Time
}

func (c *Client) proxyStatePath() string { return c.store.Path() + ".proxy-backup" }
func (c *Client) recoverSystemProxy() error {
	path := c.proxyStatePath()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return systemproxy.Recover(path)
}

type desktopProxy struct {
	*wireguard.AppProxy
	mode, target, path string
	replace            bool
	rules              *wireguard.DirectRules
}

func (c *Client) managedProxy(proxy *wireguard.AppProxy, settings wireGuardNetworkConfig, rules *wireguard.DirectRules) *desktopProxy {
	c.wireguardMu.Lock()
	grant := c.proxyConsent
	c.proxyConsent = nil
	c.wireguardMu.Unlock()
	p := &desktopProxy{AppProxy: proxy, mode: settings.policy.System, target: settings.http, path: c.proxyStatePath(), rules: rules}
	p.replace = grant != nil && grant.mode == p.mode && grant.target == p.target && time.Now().Before(grant.until)
	return p
}

func (p *desktopProxy) Activate() (func() error, error) {
	if p.mode != "pac" {
		return systemproxy.Apply(p.path, p.mode, p.target, p.replace)
	}
	url, closePAC, err := servePAC(p.rules.PAC(p.target))
	if err != nil {
		return nil, err
	}
	restore, err := systemproxy.Apply(p.path, p.mode, url, p.replace)
	if restore == nil {
		closePAC()
		return nil, err
	}
	return func() error {
		if err := restore(); err != nil {
			return err
		}
		closePAC()
		return nil
	}, err
}

// 独立回环端口，避免为系统 PAC 请求开放客户端管理面板的登录权限。
func servePAC(script string) (string, func(), error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	host := ln.Addr().String()
	path := "/" + util.RandomToken(16) + ".pac"
	srv := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || r.URL.Path != path || (r.Method != "GET" && r.Method != "HEAD") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, script)
	})}
	go func() { _ = srv.Serve(ln) }()
	return "http://" + host + path, func() { _ = srv.Close(); _ = ln.Close() }, nil
}
