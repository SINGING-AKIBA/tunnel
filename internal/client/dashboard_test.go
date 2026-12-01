package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tunnel/internal/config"
	"tunnel/internal/msg"
)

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
	if len(response.Templates) < 21 {
		t.Fatalf("协议模板目录不完整: got=%d want>=21", len(response.Templates))
	}
	byID := make(map[string]msg.ProxyTemplate, len(response.Templates))
	for _, template := range response.Templates {
		byID[template.ID] = template
	}
	for id, want := range map[string]struct {
		transport string
		port      int
	}{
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
		LogLevel: "info",
		Proxies:  []*msg.ProxyConf{{Name: "existing", Type: "tcp", LocalPort: 22}},
	}); err != nil {
		t.Fatal(err)
	}
	current := cli.store.Get()
	baseline := clientSettingsInput{
		ServerAddr: current.ServerAddr, ServerPort: current.ServerPort,
		Token: current.Token, DashboardPort: current.DashboardPort,
		DashboardUser: current.DashboardUser, DashboardPwd: current.DashboardPwd,
		LogLevel: current.LogLevel,
	}

	// 模拟其他请求先更新隧道列表和面板用户名；本次表单没有修改用户名，
	// 因此旧页面快照不能覆盖并发提交的新值。
	if err := cli.store.Update(func(cfg *config.ClientConfig) {
		cfg.Proxies = append(cfg.Proxies, &msg.ProxyConf{
			Name: "concurrent", Type: "udp", LocalPort: 53,
		})
		cfg.DashboardUser = "concurrent-admin"
	}); err != nil {
		t.Fatal(err)
	}

	needRestart, err := updateClientSettings(cli.store, baseline, clientSettingsInput{
		ServerAddr: "new.example.test", ServerPort: 7001,
		Token: "********", DashboardPort: 7401,
		DashboardUser: baseline.DashboardUser, DashboardPwd: "********",
		LogLevel: "debug",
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
