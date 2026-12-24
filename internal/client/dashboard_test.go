package client

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/wireguard"
)

func TestDisconnectVPNKeepsActiveShare(t *testing.T) {
	c := newWireGuardTestClient(t)
	injectFakeWireGuardSession(c)
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) {
		return &fakeWireGuardBackend{}, nil
	}
	conn, peer := net.Pipe()
	defer peer.Close()
	defer conn.Close()
	if !c.beginSession(conn) {
		t.Fatal("控制会话未启动")
	}
	defer c.endSession()
	c.setStatus(StatusOnline, "")
	c.setProxyStatus(&msg.ProxyConf{Name: "demo", Type: "tcp", RemotePort: 44000, Enabled: true}, true, "")
	if err := c.ConnectWireGuard(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	NewDashboard(c).handleWireGuardDisconnect(rec, httptest.NewRequest(http.MethodPost, "/api/wireguard/disconnect", nil))
	if rec.Code != http.StatusOK || c.Config().WireGuardAutoConnect {
		t.Fatal("断开 VPN 应持久关闭自动连接")
	}
	if got := c.ProxyStatuses(); len(got) != 1 || !got[0].Online || c.Status() != StatusOnline || len(c.reloadCh) != 0 {
		t.Fatal("断开 VPN 不应重载控制连接或关闭服务分享")
	}
	if err := peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); err == nil || !os.IsTimeout(err) {
		t.Fatal("断开 VPN 后控制连接应保持打开")
	}
}

func TestDesktopLaunchRequiresLocalOriginAndSingleUse(t *testing.T) {
	d := NewDashboard(newClientForLifecycleTest(t))
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 7401}
	const origin = "http://127.0.0.1:7401"
	if _, err := d.FirstLaunchURL(&net.TCPAddr{IP: net.IPv4zero, Port: 7401}); err == nil {
		t.Fatal("不应为外部地址签发首次启动链接")
	}
	issue := func() string {
		t.Helper()
		url, err := d.FirstLaunchURL(addr)
		if err != nil || !strings.HasPrefix(url, origin+"/#launch=") {
			t.Fatalf("首次启动链接生成失败: %v", err)
		}
		return strings.TrimPrefix(url, origin+"/#launch=")
	}
	login := func(ticket, from, remote string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, origin+"/api/login", strings.NewReader(`{"launch":"`+ticket+`"}`))
		req.RemoteAddr = remote
		req.Header.Set("Origin", from)
		rec := httptest.NewRecorder()
		d.Handler().ServeHTTP(rec, req)
		if rec.Code != want || strings.Contains(rec.Body.String(), ticket) {
			t.Fatalf("首次登录返回 %d，期望 %d，响应不能包含口令", rec.Code, want)
		}
		if want == http.StatusOK {
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
				t.Fatal("未建立受保护的本机会话")
			}
			req.AddCookie(cookies[0])
			if !d.authorized(req) {
				t.Fatal("首次登录未建立会话")
			}
		} else if len(rec.Result().Cookies()) != 0 {
			t.Fatal("验证失败时签发了会话")
		}
	}
	const local = "127.0.0.1:55555"
	ticket := issue()
	login(ticket, "http://127.0.0.1:7400", local, 401)
	login(ticket, origin, "192.0.2.1:80", 401)
	login("invalid", origin, local, 401)
	login(ticket, origin, local, 200)
	login(ticket, origin, local, 401)
	ticket = issue()
	d.launchExpires = time.Now().Add(-time.Second)
	login(ticket, origin, local, 401)
	ticket = issue()
	if err := d.client.store.Update(func(cfg *config.ClientConfig) {
		cfg.DashboardUser = "admin"
		cfg.DashboardPwd = "temporary"
	}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	d.handleLogin(rec, httptest.NewRequest(http.MethodPost, origin+"/api/login",
		strings.NewReader(`{"user":"admin","pwd":"temporary"}`)))
	if rec.Code != http.StatusOK {
		t.Fatal("普通面板密码登录失败")
	}
	login(ticket, origin, local, 401)
}

func TestConfigRejectsBlankDashboardUser(t *testing.T) {
	t.Setenv("TUNNEL_HOME", t.TempDir())
	for _, input := range []string{
		`{"serverPort":7001,"dashboardPort":7400,"dashboardUser":"","dashboardPwd":"new-password"}`,
		`{"baseline":{"dashboardUser":"admin"},"config":{"serverPort":7001,"dashboardPort":7400,"dashboardUser":" \t　","dashboardPwd":"new-password"}}`,
	} {
		c := newClientForLifecycleTest(t)
		before := c.Config()
		rec := httptest.NewRecorder()
		NewDashboard(c).handleConfig(rec, httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(input)))
		after := c.Config()
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "用户名") ||
			after.DashboardUser != before.DashboardUser || after.DashboardPwd != before.DashboardPwd || after.ServerPort != before.ServerPort {
			t.Errorf("blank dashboard user should reject the entire update, got HTTP %d", rec.Code)
		}
	}
}

func TestConfigRejectsCrossOriginPost(t *testing.T) {
	t.Setenv("TUNNEL_HOME", t.TempDir())
	c := newClientForLifecycleTest(t)
	before := c.Config()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7400/api/config",
		strings.NewReader(`{"serverPort":7001,"dashboardPort":7400,"dashboardUser":"changed","wireguardDnsServers":["10.0.0.53"]}`))
	req.Header.Set("Origin", "https://other.example.test")
	rec := httptest.NewRecorder()
	NewDashboard(c).handleConfig(rec, req)
	after := c.Config()
	if rec.Code != http.StatusForbidden || after.DashboardUser != before.DashboardUser ||
		!slices.Equal(after.WireGuardDNSServers, before.WireGuardDNSServers) || len(c.reloadCh) != 0 {
		t.Fatalf("cross-origin update should be rejected without changing settings, got HTTP %d", rec.Code)
	}
}

func TestWireGuardDNSSettings(t *testing.T) {
	t.Setenv("TUNNEL_HOME", t.TempDir())
	c := newClientForLifecycleTest(t)
	d := NewDashboard(c)
	read := func() clientSettingsInput {
		t.Helper()
		rec := httptest.NewRecorder()
		d.handleConfig(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
		var cfg clientSettingsInput
		if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	write := func(base, next clientSettingsInput, want int) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"baseline": base, "config": next})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		d.handleConfig(rec, httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(string(body))))
		if rec.Code != want || (want == http.StatusBadRequest && !strings.Contains(rec.Body.String(), "DNS")) {
			t.Fatalf("DNS update returned HTTP %d, want %d. %s", rec.Code, want, rec.Body.String())
		}
	}

	base := read()
	next := base
	next.WireGuardDNSServers = []string{" 10.0.0.53 ", "10.0.0.54", "10.0.0.55", "10.0.0.56"}
	write(base, next, http.StatusOK)
	saved := read()
	if !slices.Equal(saved.WireGuardDNSServers, []string{"10.0.0.53", "10.0.0.54", "10.0.0.55", "10.0.0.56"}) || len(c.reloadCh) != 1 {
		t.Fatalf("DNS not saved or reconnect not requested: %v", saved.WireGuardDNSServers)
	}
	<-c.reloadCh
	// Another tab saves an unrelated setting from an older snapshot.
	next = base
	next.DashboardUser = "updated"
	write(base, next, http.StatusOK)
	if !slices.Equal(read().WireGuardDNSServers, saved.WireGuardDNSServers) || len(c.reloadCh) != 0 {
		t.Fatal("stale snapshot replaced the chosen DNS servers")
	}

	base = read()
	next = base
	next.ServerPort++
	for _, dns := range [][]string{
		{"10.0.0.53", "10.0.0.54", "10.0.0.55", "10.0.0.56", "10.0.0.57"},
		{"0.1.2.3"}, {"240.0.0.1"},
		{"10.0.0.53", ""}, {"127.0.0.1"}, {"0.0.0.0"}, {"224.0.0.1"}, {"resolver.test"}, {"10.0.0.53:53"}, {"2001:db8::53"},
	} {
		next.WireGuardDNSServers = dns
		write(base, next, http.StatusBadRequest)
		if c.Config().ServerPort != base.ServerPort || len(c.reloadCh) != 0 || !slices.Equal(c.Config().WireGuardDNSServers, base.WireGuardDNSServers) {
			t.Fatalf("invalid DNS partially changed the configuration: %v", dns)
		}
	}
	next = base
	next.WireGuardDNSServers = []string{}
	write(base, next, http.StatusOK)
	if !slices.Equal(read().WireGuardDNSServers, config.DefaultClientConfig().WireGuardDNSServers) {
		t.Fatal("empty input should restore client defaults")
	}

	base = read()
	next = base
	next.WireGuardMode = "global"
	if runtime.GOOS == "windows" {
		conflict := next
		conflict.ServerAddr = "192.0.2.11"
		conflict.WireGuardEndpoint = "192.0.2.22:51820"
		for _, ip := range []string{"192.0.2.11", "192.0.2.22"} {
			conflict.WireGuardDNSServers = []string{ip}
			write(base, conflict, http.StatusBadRequest)
			if c.Config().ServerAddr != base.ServerAddr || c.Config().WireGuardMode != base.WireGuardMode {
				t.Fatal("DNS conflict should reject the entire update")
			}
		}
	}
	next.WireGuardDNSServers = []string{"2001:db8::53"}
	// 提交的策略不能绕过本机正在使用的 IPv6 阻断策略。
	next.WireGuardIPv6Policy = "tunnel"
	for _, policy := range []string{"blocked", "", "tunnel"} {
		if err := c.store.Update(func(cfg *config.ClientConfig) {
			cfg.WireGuardIPv6Policy = policy
		}); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "linux" && policy == "tunnel" {
			write(base, next, http.StatusOK)
			if !slices.Equal(read().WireGuardDNSServers, next.WireGuardDNSServers) {
				t.Fatal("global IPv6 resolver was not preserved")
			}
		} else {
			write(base, next, http.StatusBadRequest)
		}
	}

	// 页面仍显示全局模式，但另一个页面已切换成应用代理。
	base = next
	if err := c.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardMode = "app-proxy"
		cfg.WireGuardDNSServers = []string{"10.0.0.53"}
	}); err != nil {
		t.Fatal(err)
	}
	next.WireGuardDNSServers = []string{"2001:db8::54"}
	write(base, next, http.StatusBadRequest)

	// 切换模式也必须校验原有 DNS。可在同一次提交中显式改为 IPv4。
	if err := c.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardMode = "global"
		cfg.WireGuardDNSServers = []string{"2001:db8::53"}
	}); err != nil {
		t.Fatal(err)
	}
	base = read()
	next = base
	next.DashboardUser = "new-admin"
	next.WireGuardDNSServers = nil
	write(base, next, http.StatusOK)
	if got := read(); got.DashboardUser != next.DashboardUser || !slices.Equal(got.WireGuardDNSServers, base.WireGuardDNSServers) {
		t.Fatal("saving unrelated settings changed the existing IPv6 resolver")
	}
	next.WireGuardMode = "app-proxy"
	write(base, next, http.StatusBadRequest)
	next.WireGuardDNSServers = base.WireGuardDNSServers
	write(base, next, http.StatusBadRequest)
	if got := read(); got.WireGuardMode != "global" || !slices.Equal(got.WireGuardDNSServers, base.WireGuardDNSServers) {
		t.Fatal("mode change partially applied with an incompatible DNS server")
	}
	next.WireGuardDNSServers = []string{"10.0.0.54"}
	write(base, next, http.StatusOK)
	if got := read(); got.WireGuardMode != "app-proxy" || !slices.Equal(got.WireGuardDNSServers, next.WireGuardDNSServers) {
		t.Fatal("mode change with a compatible DNS server did not apply")
	}
}

func TestEnrollmentProtectsPublishingIdentity(t *testing.T) {
	t.Setenv("TUNNEL_HOME", t.TempDir())
	cli := newClientForLifecycleTest(t)
	d := NewDashboard(cli)
	pin := strings.Repeat("a", 64)
	if err := cli.store.Update(func(cfg *config.ClientConfig) {
		cfg.Token = "publisher"
		cfg.ServerAddr = "publish.example.test"
		cfg.WireGuardServerFingerprint = pin
		cfg.Proxies = []*msg.ProxyConf{{Name: "site", LocalPort: 8080, Enabled: true}}
	}); err != nil {
		t.Fatal(err)
	}
	read := func() clientSettingsInput {
		t.Helper()
		rec := httptest.NewRecorder()
		d.handleConfig(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
		var cfg clientSettingsInput
		if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(rec.Body.String(), "wg1.") || cfg.Token != "********" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("面板不应回传邀请码或发布令牌明文")
		}
		return cfg
	}
	write := func(old, next clientSettingsInput, want int) {
		t.Helper()
		data, err := json.Marshal(map[string]any{"baseline": old, "config": next})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		d.handleConfig(rec, httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(string(data))))
		if rec.Code != want {
			t.Fatalf("面板配置保存返回 %d，预期 %d", rec.Code, want)
		}
	}
	before := read()
	next := before
	next.WireGuardEnrollmentToken = "not-an-invitation"
	write(before, next, http.StatusBadRequest)
	next.WireGuardEnrollmentToken = "wg1." + strings.Repeat("b", 64) + "." + strings.Repeat("B", 43)
	write(before, next, http.StatusBadRequest)
	next.WireGuardEnrollmentToken = "wg1." + pin + "." + strings.Repeat("A", 43)
	next.ServerAddr = "other.example.test"
	write(before, next, http.StatusBadRequest)
	if !sameControlIdentity(cli.Config(), config.ClientConfig{
		ServerAddr: before.ServerAddr, ServerPort: before.ServerPort, Token: "publisher",
		WireGuardPrivateKeyPath: before.WireGuardPrivateKeyPath, WireGuardServerFingerprint: pin,
	}) {
		t.Fatal("无效的配置变更影响了现有身份")
	}
	next.ServerAddr = before.ServerAddr
	write(before, next, http.StatusOK)
	masked := read()
	if masked.WireGuardEnrollmentToken != "********" {
		t.Fatal("待消费的邀请码应脱敏")
	}
	edited := masked
	edited.LogLevel = "warn"
	write(masked, edited, http.StatusOK)
	got := cli.Config()
	if got.WireGuardEnrollmentToken != next.WireGuardEnrollmentToken ||
		got.WireGuardServerFingerprint != pin || got.Token != "publisher" ||
		len(got.Proxies) != 1 || !got.Proxies[0].Enabled {
		t.Fatal("编辑面板配置时应保留邀请、身份和有效映射")
	}
	cancel := func() int {
		rec := httptest.NewRecorder()
		d.handleCancelEnrollment(rec, httptest.NewRequest(http.MethodPost, "/api/wireguard/cancel-enrollment", nil))
		return rec.Code
	}
	if cancel() != http.StatusOK {
		t.Fatal("应能放弃未完成的邀请")
	}
	got = cli.Config()
	if got.WireGuardEnrollmentToken != "" || got.WireGuardServerFingerprint != pin ||
		got.Token != "publisher" || got.ServerAddr != before.ServerAddr || len(got.Proxies) != 1 || !got.Proxies[0].Enabled {
		t.Fatal("取消邀请后应保留原发布身份和映射")
	}
	if err := cli.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardDeviceToken = "registered"
		cfg.WireGuardApprovalPending = true
		cfg.WireGuardAutoConnect = true
	}); err != nil {
		t.Fatal(err)
	}
	if cancel() != http.StatusConflict || !cli.Config().WireGuardAutoConnect || cli.Config().WireGuardDeviceToken != "registered" {
		t.Fatal("不能用过时的取消请求清除已注册、待审批的设备")
	}
}

func TestProxyTemplatesEndpointReturnsCatalog(t *testing.T) {
	dashboard := NewDashboard(newClientForLifecycleTest(t))
	req := httptest.NewRequest(http.MethodGet, "/api/proxy/templates", nil)
	rec := httptest.NewRecorder()
	dashboard.handleProxyTemplates(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("协议模板 API 应返回 200，得到 %d", rec.Code)
	}
	var response struct {
		Templates []msg.ProxyTemplate `json:"templates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("解析协议模板响应失败: %v", err)
	}
	if len(response.Templates) < 22 {
		t.Fatalf("协议模板目录不完整: got=%d want>=22", len(response.Templates))
	}
	byID := make(map[string]msg.ProxyTemplate, len(response.Templates))
	for _, template := range response.Templates {
		byID[template.ID] = template
	}
	for id, want := range map[string]struct {
		transport string
		port      int
	}{
		"web-http":       {"tcp", 8080},
		"ssh":            {"tcp", 22},
		"ftp-control":    {"tcp", 21},
		"mysql":          {"tcp", 3306},
		"postgresql":     {"tcp", 5432},
		"redis":          {"tcp", 6379},
		"mongodb":        {"tcp", 27017},
		"rdp":            {"tcp", 3389},
		"vnc":            {"tcp", 5900},
		"smtp-relay":     {"tcp", 25},
		"smtp":           {"tcp", 587},
		"imap":           {"tcp", 143},
		"imaps":          {"tcp", 993},
		"mqtt":           {"tcp", 1883},
		"mqtt-tls":       {"tcp", 8883},
		"minecraft-java": {"tcp", 25565},
		"socks5-tcp":     {"tcp", 1080},
		"http-proxy-tcp": {"tcp", 8080},
		"dns-udp":        {"udp", 53},
		"ntp":            {"udp", 123},
		"syslog-udp":     {"udp", 514},
		"wireguard":      {"udp", 51820},
	} {
		got, ok := byID[id]
		if !ok || got.Type != want.transport || got.Port != want.port {
			t.Errorf("模板 %s 不存在或默认值错误: got=%+v", id, got)
		}
	}
}

func TestUpdateClientSettingsPreservesConcurrentStoreChanges(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	if err := cli.store.Set(config.ClientConfig{
		ServerAddr: "old.example.test", ServerPort: 7000,
		Token: "existing-token", DashboardPort: 7400,
		DashboardUser: "admin", DashboardPwd: "existing-password",
		LogLevel:            "info",
		WireGuardAllowedIPs: []string{"10.0.0.0/24"},
		Proxies:             []*msg.ProxyConf{{Name: "existing", Type: "tcp", LocalPort: 22}},
	}); err != nil {
		t.Fatal(err)
	}
	current := cli.store.Get()
	baseline := clientSettingsInput{
		ServerAddr: current.ServerAddr, ServerPort: current.ServerPort,
		Token: current.Token, DashboardPort: current.DashboardPort,
		DashboardUser: current.DashboardUser, DashboardPwd: current.DashboardPwd,
		LogLevel:            current.LogLevel,
		WireGuardAllowedIPs: current.WireGuardAllowedIPs,
	}

	// 模拟其他请求先更新隧道列表和面板用户名；本次表单没有修改用户名，
	// 因此旧页面快照不能覆盖并发提交的新值。
	if err := cli.store.Update(func(cfg *config.ClientConfig) {
		cfg.Proxies = append(cfg.Proxies, &msg.ProxyConf{
			Name: "concurrent", Type: "udp", LocalPort: 53,
		})
		cfg.DashboardUser = "concurrent-admin"
		cfg.WireGuardAllowedIPs = []string{"10.1.0.0/24"}
	}); err != nil {
		t.Fatal(err)
	}

	needRestart, err := updateClientSettings(cli.store, baseline, clientSettingsInput{
		ServerAddr: "new.example.test", ServerPort: 7001,
		Token: "********", DashboardPort: 7401,
		DashboardUser: baseline.DashboardUser, DashboardPwd: "********",
		LogLevel:            "debug",
		WireGuardAllowedIPs: baseline.WireGuardAllowedIPs,
	})
	if err != nil {
		t.Fatalf("更新客户端设置失败: %v", err)
	}
	if !needRestart {
		t.Fatal("修改面板监听端口应提示需要重启")
	}

	got := cli.store.Get()
	if got.ServerAddr != "new.example.test" || got.ServerPort != 7001 || got.DashboardPort != 7401 {
		t.Fatalf("客户端连接设置未更新: %+v", got)
	}
	if got.DashboardUser != "concurrent-admin" {
		t.Fatalf("旧页面快照覆盖了并发修改的面板用户名: %q", got.DashboardUser)
	}
	if !slices.Equal(got.WireGuardAllowedIPs, []string{"10.1.0.0/24"}) {
		t.Fatalf("旧页面快照覆盖了服务器重新下发的路由: %v", got.WireGuardAllowedIPs)
	}
	if got.Token != "existing-token" || got.DashboardPwd != "existing-password" {
		t.Fatal("未修改的凭据占位符应保留原值")
	}
	if len(got.Proxies) != 2 || got.Proxies[0].Name != "existing" || got.Proxies[1].Name != "concurrent" {
		t.Fatalf("设置更新覆盖了最新隧道列表: %+v", got.Proxies)
	}
}

func TestConfigDirHonorsTunnelHomeOverride(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-tunnel-home")
	t.Setenv("TUNNEL_HOME", dir)
	if got := ConfigDir(); got != dir {
		t.Fatalf("ConfigDir() = %q, want TUNNEL_HOME %q", got, dir)
	}
}

func TestConfigDirUsesXDGConfigHomeOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("XDG config directory behavior is Linux-specific")
	}
	t.Setenv("TUNNEL_HOME", "")
	base := filepath.Join(t.TempDir(), "xdg")
	t.Setenv("XDG_CONFIG_HOME", base)
	want := filepath.Join(base, "TunnelClient")
	if got := ConfigDir(); got != want {
		t.Fatalf("ConfigDir() = %q, want %q", got, want)
	}
}

func TestWriteDashboardAccessInfo(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tunnel-data")
	t.Setenv("TUNNEL_HOME", dir)
	cfg := config.ClientConfig{
		DashboardPort: 7412,
		DashboardUser: "local-admin",
		DashboardPwd:  "local-secret",
	}
	if err := WriteDashboardAccessInfo(cfg); err != nil {
		t.Fatal(err)
	}
	accessPath := filepath.Join(dir, "dashboard-access.txt")
	data, err := os.ReadFile(accessPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(accessPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("dashboard access file permissions = %o, want 600", info.Mode().Perm())
	}
	for _, want := range []string{"http://127.0.0.1:7412", "local-admin", "local-secret"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("dashboard access file missing %q: %s", want, data)
		}
	}
}
