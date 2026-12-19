package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnel/internal/config"
)

func TestMCPDashboard(t *testing.T) {
	dir := t.TempDir()
	cfg := config.ServerConfig{
		Token: "test-tunnel-secret", DashboardPwd: "test-dashboard-secret", BindAddr: "127.0.0.1",
		ControlTLSCertPath: filepath.Join(dir, "control.crt"), ControlTLSKeyPath: filepath.Join(dir, "control.key"),
		MCPPublicURL: "http://invalid/mcp",
	}
	d, store := newDashTest(t, cfg)
	defer d.server.Close()
	if err := d.server.startMCP(cfg); err == nil {
		t.Fatal("错误的历史配置不应启动监听")
	}
	handler := d.Handler()
	d.sessions["test-sess"] = timeNowAddHour()
	const origin = "https://admin.example.org"
	call := func(from string, body any, want int) mcpStatus {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		method := "POST"
		if body == nil {
			method = "GET"
		}
		r := httptest.NewRequest(method, origin+"/api/mcp/config", bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		if from != "" {
			r.AddCookie(&http.Cookie{Name: "tunnel_srv_sess", Value: "test-sess"})
			r.Header.Set("Origin", from)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s 期望 %d 实际 %d %s", method, want, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), cfg.Token) || strings.Contains(w.Body.String(), cfg.DashboardPwd) {
			t.Fatal("状态泄漏其他配置的凭据")
		}
		var status mcpStatus
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		return status
	}
	call("", nil, 401)
	call("", map[string]any{}, 401)
	before := call(origin, nil, 200)
	if before.Failure == "" || before.Listening != "" {
		t.Fatal("应显示启动失败以便在面板修复")
	}
	call(origin, map[string]any{"enabled": false}, 400)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	next := mcpSettings{PublicURL: "https://mcp.example.org/mcp", ProxyPort: ln.Addr().(*net.TCPAddr).Port}
	draft := next
	draft.PublicURL = "https://mcp.example.org/"
	payload := map[string]any{"enabled": true, "config": draft, "baseline": before.Config}
	call("https://untrusted.example.org", payload, 403)
	call(origin, payload, 400) // 端口被占用。
	if got := call(origin, nil, 200); got != before {
		t.Fatal("失败后历史配置被修改")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	after := call(origin, payload, 200)
	if after.Listening != addr || after.Failure != "" || len(after.Fingerprint) != 64 || after.Config != next {
		t.Fatalf("配置未生效 %+v", after)
	}
	call(origin, payload, 409)
	for _, raw := range []string{"mcp.example.org", "https://mcp.example.org", "https://mcp.example.org/mcp/", "https://mcp.example.org:443/mcp"} {
		draft.PublicURL = raw
		got := call(origin, map[string]any{"enabled": true, "config": draft, "baseline": next}, 200)
		if got != after || d.server.mcp.publicURL() != next.PublicURL {
			t.Fatalf("面板与实际公网入口不一致 %q %+v", raw, got)
		}
	}
	for _, raw := range []string{"http://" + addr + "/mcp", "https://mcp.example.org/admin", "https://mcp.example.org/?token=secret"} {
		draft.PublicURL = raw
		call(origin, map[string]any{"enabled": true, "config": draft, "baseline": next}, 400)
	}
	if got := call(origin, nil, 200); got != after {
		t.Fatal("错误地址覆盖了原有入口")
	}
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	saved := store.Get()
	if mcpSettingsOf(saved) != next || saved.Token != cfg.Token || saved.DashboardPwd != cfg.DashboardPwd {
		t.Fatal("落盘结果错误")
	}
	d.server.mcp.close()
	if err := d.server.startMCP(saved); err != nil {
		t.Fatal(err)
	}
	if got := call(origin, nil, 200); got != after {
		t.Fatal("重新启动未恢复配置")
	}
	// 用同名目录模拟配置无法写入，验证新端口被释放，旧端口仍提供服务。
	if err := os.Rename(store.Path(), store.Path()+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(store.Path(), 0700); err != nil {
		t.Fatal(err)
	}
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	otherAddr := other.Addr().String()
	next.ProxyPort = other.Addr().(*net.TCPAddr).Port
	other.Close()
	call(origin, map[string]any{"enabled": true, "config": next, "baseline": after.Config}, 400)
	if got := call(origin, nil, 200); got != after {
		t.Fatal("写入失败后丢失原监听或配置")
	}
	retry, err := net.Listen("tcp", otherAddr)
	if err != nil {
		t.Fatal("写入失败后没有释放新端口", err)
	}
	retry.Close()
	req, err := http.NewRequest("POST", "http://"+addr+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "mcp.example.org"
	req.Header.Set("X-Forwarded-Proto", "https")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatal("写入失败后旧端口鉴权异常")
	}
}
