package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/server"
	"tunnel/internal/util"
)

// 使用真实的嵌入式面板和回环转发，不需要公网账号、管理员权限或 VPN 网卡。
func TestClientOnboardingBrowser(t *testing.T) {
	if os.Getenv("TUNNEL_BROWSER_TEST") != "1" {
		t.Skip("设置 TUNNEL_BROWSER_TEST=1 并提供 Node.js、playwright-core 与 Chromium 后运行")
	}
	dir := t.TempDir()
	t.Setenv("TUNNEL_HOME", dir)
	secret := func() string {
		s, err := util.SecureRandomToken(16)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "tunnel-local-preview")
	}))
	defer page.Close()
	cfg := config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: freePort(t), LogLevel: "error",
		DashboardUser: "admin", DashboardPwd: secret(), Token: secret(),
		ControlTLSCertPath: filepath.Join(dir, "server.crt"), ControlTLSKeyPath: filepath.Join(dir, "server.key"),
		AllowPorts: "41001-42000",
	}
	srv := server.New(newSrvStore(t, cfg))
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, cfg.BindPort)
	admin := httptest.NewServer(server.NewDashboard(srv).Handler())
	defer admin.Close()

	cc := config.DefaultClientConfig()
	cc.LogLevel = "error"
	cc.DashboardPwd = secret()
	cli := client.New(newCliStore(t, cc))
	go cli.RunDesktop()
	defer cli.Close()
	dash := client.NewDashboard(cli)
	panel := httptest.NewServer(dash.Handler())
	defer panel.Close()
	launch, err := dash.FirstLaunchURL(panel.Listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	// 临时凭据走标准输入，避免出现在命令行和测试日志中。
	input, err := json.Marshal(map[string]any{
		"launch": launch, "client": panel.URL, "server": admin.URL,
		"mcpPort":     freePort(t),
		"localPort":   page.Listener.Addr().(*net.TCPAddr).Port,
		"controlPort": cfg.BindPort, "token": cfg.Token, "password": cc.DashboardPwd, "admin": cfg.DashboardPwd,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "tools", "ci", "onboarding.cjs"))
	cmd.Stdin = bytes.NewReader(input)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("浏览器验收失败: %v\n%s", err, out)
	} else {
		t.Logf("%s", out)
	}
	saved := cli.Config()
	if saved.Token != cfg.Token || saved.WireGuardServerFingerprint != srv.ControlTLSFingerprint() ||
		len(saved.Proxies) != 1 || saved.Proxies[0].Enabled || saved.Proxies[0].RemotePort != 0 {
		t.Fatal("发布权限、自动分配或停止后的状态与用户选择不符")
	}
}
