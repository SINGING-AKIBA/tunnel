package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/diagnostics"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

func TestDiagnosticsThroughTunnel(t *testing.T) {
	bind, remote, local := freePort(t), freePort(t), freePort(t)
	srv := server.New(newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bind, DashboardPort: freePort(t), DashboardUser: "admin", DashboardPwd: "test", Token: "test", LogLevel: "error",
		ControlTLSCertPath: filepath.Join(t.TempDir(), "control.pem"), ControlTLSKeyPath: filepath.Join(t.TempDir(), "control.key"),
	}))
	pin := srv.ControlTLSFingerprint()
	if pin == "" {
		t.Fatal("生成控制证书失败")
	}
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bind)
	cli := client.New(newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bind, Token: "test", DashboardUser: "admin", DashboardPwd: "test", LogLevel: "error",
		WireGuardServerFingerprint: pin,
		Proxies:                    []*msg.ProxyConf{{Name: "diag", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: local, RemotePort: remote, Enabled: true}},
	}))
	go cli.Run()
	defer cli.Close()
	waitProxyOnline(t, cli, "diag", 10*time.Second)
	panel, request := diagnosticPanel(t, cli)
	start := fmt.Sprintf(`{"action":"start","port":%d,"password":"test"}`, local)
	request("diagnostics", start, panel.URL, 401)
	request("login", `{"user":"admin","pwd":"test"}`, panel.URL, 200)
	request("diagnostics", start, "http://other.invalid", 403)
	request("diagnostics", strings.Replace(start, "test", "wrong", 1), panel.URL, 403)
	request("diagnostics", `{"action":"startPublic","password":"test"}`, panel.URL, 409)
	var response struct {
		Device diagnostics.Device `json:"device"`
	}
	if err := json.Unmarshal(request("diagnostics", start, panel.URL, 200), &response); err != nil {
		t.Fatal(err)
	}
	device := response.Device
	device.Address = fmt.Sprintf("127.0.0.1:%d", remote)
	result, err := device.Call(t.Context(), "get_system_info")
	if err != nil || !strings.Contains(result.Output, "CPU") {
		t.Fatalf("诊断失败 %v", err)
	}
	status := request("diagnostics", "", panel.URL, 200)
	if bytes.Contains(status, []byte(device.Token)) || !bytes.Contains(status, []byte("get_system_info")) {
		t.Fatal("凭据泄漏或缺少调用记录")
	}
	request("diagnostics", `{"action":"stop"}`, panel.URL, 200)
	if _, err := device.Call(t.Context(), "get_system_info"); err == nil {
		t.Fatal("撤销后仍可穿透访问")
	}
}

func diagnosticPanel(t *testing.T, cli *client.Client) (*httptest.Server, func(string, string, string, int) []byte) {
	t.Helper()
	return testPanel(t, client.NewDashboard(cli).Handler())
}

func testPanel(t *testing.T, handler http.Handler) (*httptest.Server, func(string, string, string, int) []byte) {
	t.Helper()
	panel := httptest.NewServer(handler)
	t.Cleanup(panel.Close)
	browser := panel.Client()
	browser.Jar, _ = cookiejar.New(nil)
	request := func(path, body, origin string, want int) []byte {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		req, err := http.NewRequest(method, panel.URL+"/api/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s 期望 %d，实际 %d", path, want, resp.StatusCode)
		}
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	return panel, request
}
