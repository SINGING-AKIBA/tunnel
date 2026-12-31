package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"time"

	"tunnel/internal/wireguard"
)

// Only an explicit dashboard action may initiate this external request.
// Never use the system proxy or a caller-supplied destination.
func (d *Dashboard) handleWireGuardCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "仅支持 POST"})
		return
	}
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "请从本机客户端操作"})
		return
	}
	c := d.client
	c.wireguardMu.Lock()
	session := c.wireguardSession
	backend := c.wireguardBackend
	dns := slices.Clone(c.wireguardNetwork.dns)
	c.wireguardMu.Unlock()
	status := c.WireGuardStatus()
	if session == nil || status.State != wireguard.ClientConnected || !status.HasHandshake || len(dns) == 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "请先连接 VPN 并等待握手完成。"})
		return
	}
	var dial func(context.Context, string, string) (net.Conn, error)
	var err error
	if userspace, ok := backend.(tunnelDialer); ok {
		dial, err = wireguard.NewTunnelDialContext(dns, userspace.DialContext)
	} else {
		dial, err = wireguard.NewInterfaceDialContext(status.Interface, dns...)
	}
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "无法使用当前隧道网卡，请重新连接。"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	// The transport may detach a dial from the request. Keep DNS retries and
	// connection setup inside this check's lifetime, even on a dead uplink.
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			dialCtx, stop := context.WithTimeout(ctx, 9*time.Second)
			defer stop()
			return dial(dialCtx, network, address)
		},
	}
	ok, message := checkTunnelHTTPS(ctx, transport)
	c.wireguardMu.Lock()
	changed := session != c.wireguardSession
	c.wireguardMu.Unlock()
	if changed {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "VPN 连接已变化，请重新检测。"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "message": message})
}

func checkTunnelHTTPS(ctx context.Context, transport http.RoundTripper) (bool, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.microsoft.com/", nil)
	if err != nil {
		return false, "无法创建检测请求。"
	}
	// RoundTrip does not follow redirects to other hosts.
	res, err := transport.RoundTrip(req)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			return false, "已握手，但域名解析失败。请管理员在服务端「WireGuard 设备」检查转发和 NAT，并核对「应用端口放行」中的 DNS 与客户端隧道 DNS 一致。"
		}
		return false, "已握手，但无法通过隧道连接微软 HTTPS 站点。请管理员检查服务端转发、NAT 和 TCP 443。若 FORWARD 默认丢弃，可在「应用端口放行」预览网页访问设置。"
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 400 {
		return false, "已连通 HTTPS，但微软站点返回异常状态。请再用浏览器验证其他网站。"
	}
	if res.StatusCode < 300 {
		if n, err := io.Copy(io.Discard, io.LimitReader(res.Body, 4096)); err != nil || n == 0 {
			return false, "已连通 HTTPS，但未能读取网页内容。请检查网络质量和隧道 MTU。"
		}
	}
	return true, "通过隧道访问微软 HTTPS 站点成功。若浏览器仍打不开网页，请检查系统代理和浏览器的代理设置。"
}
