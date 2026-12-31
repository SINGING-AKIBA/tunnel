package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/wireguard"
)

func TestRegionPreview(t *testing.T) {
	const sample = "apnic|*|ipv4|*|2|summary\napnic|CN|ipv4|1.2.4.0|768|20260701|allocated\napnic|JP|ipv4|2.3.4.0|256|20260701|assigned\n"
	ranges, err := apnicCN(strings.NewReader(sample))
	if err != nil || !slices.Equal(ranges, []string{"1.2.4.0/23", "1.2.6.0/24"}) {
		t.Fatal(ranges, err)
	}
	for _, bad := range []string{strings.Replace(sample, "|2|", "|7|", 1), strings.Replace(sample, "1.2.4.0", "10.1.2.3", 1), strings.Replace(sample, "768", "0", 1)} {
		if _, err := apnicCN(strings.NewReader(bad)); err == nil {
			t.Fatal(bad)
		}
	}
	d := NewDashboard(newClientForLifecycleTest(t))
	for _, test := range []struct {
		method, origin, header string
		status                 int
	}{{"GET", "", "", 405}, {"POST", "", "", 403}, {"POST", "http://example.org", "CN", 403}} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(test.method, "http://127.0.0.1:7400/api/wireguard/region", nil)
		req.Header.Set("X-Tunnel-Region", test.header)
		req.Header.Set("Origin", test.origin)
		d.handleProxyRegion(rec, req)
		if rec.Code != test.status {
			t.Fatal(rec.Code)
		}
	}
	if file := os.Getenv("TUNNEL_APNIC_FIXTURE"); file != "" {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		ranges, err := apnicCN(f)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.DefaultClientConfig()
		cfg.WireGuardProxyPolicy.CNIPv4 = strings.Join(ranges, "\n")
		if _, err := validateProxySettings(cfg); err != nil {
			t.Fatal(err)
		}
		t.Logf("完整分配表合并为 %d 个网段", len(ranges))
	}
}

func TestProxyPolicySettings(t *testing.T) {
	c := newWireGuardTestClient(t)
	cfg := c.Config()
	p := config.ProxyPolicy{System: "pac", Direct: "example.org,10.20.0.0/16", BypassLAN: true}
	base := clientSettingsInput{WireGuardProxyHTTPAddr: cfg.WireGuardProxyHTTPAddr, WireGuardProxySOCKS5Addr: cfg.WireGuardProxySOCKS5Addr}
	next := base
	next.WireGuardProxyPolicy = &p
	next.WireGuardProxyHTTPAddr = "127.0.0.1:11808"
	next.WireGuardProxySOCKS5Addr = next.WireGuardProxyHTTPAddr
	if _, err := updateClientSettings(c.store, base, next); err != nil {
		t.Fatal(err)
	}
	if c.Config().WireGuardProxyPolicy != p || !clientConnectionSettingsChanged(cfg, c.Config()) {
		t.Fatal("代理配置未生效")
	}
	for _, addr := range []string{"127.0.0.1:0", "127.0.0.1:65536", "0.0.0.0:10808", "example.net:10809", "127.0.0.1:7400"} {
		bad := next
		bad.WireGuardProxyHTTPAddr = addr
		if _, err := updateClientSettings(c.store, next, bad); !errors.Is(err, errProxySettings) || c.Config().WireGuardProxyHTTPAddr != next.WireGuardProxyHTTPAddr {
			t.Fatalf("错误的本地代理地址 %s，err=%v", addr, err)
		}
	}
	for _, v := range []config.ProxyPolicy{{System: "test"}, {Direct: "https://example.org"}, {Direct: "0.0.0.0/0"}} {
		bad := next
		bad.WireGuardProxyPolicy = &v
		if _, err := updateClientSettings(c.store, next, bad); !errors.Is(err, errProxySettings) || c.Config().WireGuardProxyPolicy != p {
			t.Fatal(v, err)
		}
	}
}

func TestProxyConsentIsOneUse(t *testing.T) {
	c := newWireGuardTestClient(t)
	n := wireGuardNetworkConfig{http: "127.0.0.1:11808", policy: config.ProxyPolicy{System: "auto"}}
	c.proxyConsent = &proxyConsent{"auto", n.http, time.Now().Add(time.Minute)}
	if !c.managedProxy(nil, n, nil).replace || c.managedProxy(nil, n, nil).replace {
		t.Fatal("接管授权重复使用")
	}
	c.proxyConsent = &proxyConsent{"pac", n.http, time.Now().Add(time.Minute)}
	if c.managedProxy(nil, n, nil).replace {
		t.Fatal("跨模式使用接管授权")
	}
	c.proxyConsent = &proxyConsent{"auto", n.http, time.Now().Add(-time.Minute)}
	if c.managedProxy(nil, n, nil).replace {
		t.Fatal("接管授权未过期")
	}
}

func TestLocalPAC(t *testing.T) {
	d, err := wireguard.ParseDirectRules(true, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	script := d.PAC("127.0.0.1:11808")
	url, stop, err := servePAC(script)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatal(url)
	}
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || string(body) != script || res.Header.Get("Content-Type") != "application/x-ns-proxy-autoconfig" || !strings.Contains(script, "PROXY 127.0.0.1:11808") {
		t.Fatal(string(body), err)
	}
	req, _ := http.NewRequest("GET", url, nil)
	req.Host = "example.org"
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatal(res.Status)
	}
	stop()
	if res, err = client.Get(url); err == nil {
		res.Body.Close()
		t.Fatal("PAC 在会话结束后仍可访问")
	}
}

type probeBackend struct {
	fakeWireGuardBackend
	target string
}

func (b *probeBackend) PeerStats() ([]wireguard.PeerStats, error) {
	if b.target != "" {
		return []wireguard.PeerStats{{LastHandshake: time.Now()}}, nil
	}
	return nil, nil
}
func (b *probeBackend) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	b.target = network + " " + address
	a, z := net.Pipe()
	z.Close()
	return a, nil
}

func TestUserspaceHandshakeAndNoSystemRoutes(t *testing.T) {
	c := newWireGuardTestClient(t)
	b := &probeBackend{}
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) { return b, nil }
	c.newWireGuardAppProxy = func(p wireguard.AppProxyConfig) (wireguard.AppProxyRunner, error) {
		if p.TunnelDial == nil {
			t.Fatal("未用用户态隧道拨号")
		}
		return fakeWireGuardAppProxy{}, nil
	}
	if err := c.ConnectWireGuard(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got := c.WireGuardStatus()
	if b.target != "udp 10.250.0.254:9" || !got.Userspace || !got.HasHandshake || got.Interface != "" {
		t.Fatal(b.target, got)
	}
}
