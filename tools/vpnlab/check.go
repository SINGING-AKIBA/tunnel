package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"tunnel/internal/config"
)

var errProxyAddress = errors.New("测试代理必须使用本机端口")

// No environment proxies, redirects, direct fallback, or caller-supplied
// destinations. A successful socket or TLS handshake alone is insufficient.
func checkWeb(ctx context.Context, scheme, addr string) error {
	a, err := netip.ParseAddrPort(addr)
	if err != nil || a.Addr().String() != loopback || a.Port() == 0 || (scheme != "socks5h" && scheme != "http") {
		return errProxyAddress
	}
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: scheme, Host: addr}), DisableKeepAlives: true}
	c := http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer c.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	if err != nil {
		return err
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	page, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil || res.StatusCode != http.StatusOK || !bytes.Contains(page, []byte("Example Domain")) {
		return errors.New("未读到预期的 Example Domain 页面")
	}
	return nil
}

func verifyDesktop(ctx context.Context, cfg config.ClientConfig) {
	for _, p := range []struct{ name, scheme, addr string }{
		{"SOCKS5", "socks5h", cfg.WireGuardProxySOCKS5Addr},
		{"HTTP CONNECT", "http", cfg.WireGuardProxyHTTPAddr},
	} {
		// It takes a few seconds after the dashboard opens to enroll,
		// create the Wintun interface and start both proxy listeners.
		deadline := time.Now().Add(35 * time.Second)
		for time.Now().Before(deadline) {
			conn, err := net.DialTimeout("tcp4", p.addr, time.Second)
			if err == nil {
				conn.Close()
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
		if err := checkWeb(ctx, p.scheme, p.addr); err != nil {
			if ctx.Err() != nil {
				return
			}
			fmt.Printf("%s 未能验证网页，请查看面板的握手和连通性状态。\n", p.name)
		} else {
			fmt.Printf("%s 已通过 HTTPS 读取 Example Domain，HTTP 200。\n", p.name)
		}
	}
}
