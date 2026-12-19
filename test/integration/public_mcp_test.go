package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/server"
)

type mcpTransport struct {
	base  http.RoundTripper
	token string
}

func (a mcpTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+a.token)
	return a.base.RoundTrip(r)
}

// 使用独立的 HTTPS 和控制连接证书；测试进程不运行 tunnel-mcp，也不创建 TCP 代理。
func TestPublicMCPThroughTLSControl(t *testing.T) {
	dir := t.TempDir()
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	pair := certServer.TLS.Certificates[0]
	certServer.Close()
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "https.crt"), filepath.Join(dir, "https.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer tr.CloseIdleConnections()
	bind := freePort(t)
	endpoint := fmt.Sprintf("https://127.0.0.1:%d/mcp", freePort(t))
	srv := server.New(newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bind, Token: "test", LogLevel: "error",
		ControlTLSCertPath: filepath.Join(dir, "ctrl.crt"), ControlTLSKeyPath: filepath.Join(dir, "ctrl.key"),
		DashboardUser: "admin", DashboardPwd: "test",
	}))
	pin := srv.ControlTLSFingerprint()
	if pin == "" {
		t.Fatal("未生成控制证书")
	}
	go func() {
		if err := srv.Run(); err != nil {
			t.Errorf("服务端启动失败 %v", err)
		}
	}()
	defer srv.Close()
	waitListen(t, bind)
	cli := client.New(newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bind, Token: "test", LogLevel: "error",
		WireGuardServerFingerprint: pin, DashboardUser: "admin", DashboardPwd: "test",
	}))
	go cli.Run()
	defer cli.Close()
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	panel, request := diagnosticPanel(t, cli)
	request("login", `{"user":"admin","pwd":"test"}`, panel.URL, 200)
	runID := cli.RunID()
	waitForURL := func(want string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			var state struct {
				MCPURL  string
				Public  bool
				Address string
			}
			if err := json.Unmarshal(request("diagnostics", "", panel.URL, 200), &state); err != nil {
				t.Fatal(err)
			}
			if cli.RunID() != runID {
				t.Fatal("修改配置导致控制连接断开")
			}
			if state.MCPURL == want && !state.Public && state.Address == "" {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("客户端未同步地址或未清理旧授权 %+v", state)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitForURL("")
	admin, submit := testPanel(t, server.NewDashboard(srv).Handler())
	submit("login", `{"user":"admin","pwd":"test"}`, admin.URL, 200)
	var baseline = map[string]any{}
	apply := func(enabled bool, path string, want int) {
		t.Helper()
		settings := map[string]any{"mcpPublicURL": endpoint, "mcpTLSCertPath": certFile, "mcpTLSKeyPath": path}
		if baseline["mcpPublicURL"] == endpoint {
			// 再次保存等价的根地址，服务端应保留现有授权。
			settings["mcpPublicURL"] = strings.TrimSuffix(endpoint, "/mcp") + "/"
		}
		body, err := json.Marshal(map[string]any{"enabled": enabled, "baseline": baseline, "config": settings})
		if err != nil {
			t.Fatal(err)
		}
		reply := submit("mcp/config", string(body), admin.URL, want)
		if want != 200 {
			return
		}
		var status struct {
			Config             map[string]any
			ControlFingerprint string
			Listening          string
		}
		if err := json.Unmarshal(reply, &status); err != nil {
			t.Fatal(err)
		}
		if enabled && (status.ControlFingerprint != pin || "https://"+status.Listening+"/mcp" != endpoint || status.Config["mcpPublicURL"] != endpoint) {
			t.Fatal("服务端面板未显示正确的证书指纹或地址")
		}
		if !enabled && (status.Listening != "" || status.Config["mcpPublicURL"] != "") {
			t.Fatal("公网入口未关闭")
		}
		baseline = status.Config
	}
	apply(true, keyFile, 200)
	waitForURL(endpoint)
	start := func() string {
		var grant struct {
			Bearer string `json:"bearer"`
			Status struct {
				Address string
				Public  bool
			}
		}
		if err := json.Unmarshal(request("diagnostics", `{"action":"startPublic","password":"test"}`, panel.URL, 200), &grant); err != nil {
			t.Fatal(err)
		}
		if grant.Status.Address != endpoint || !grant.Status.Public || grant.Bearer == "" {
			t.Fatal("未返回公网授权")
		}
		return grant.Bearer
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	postStatus := func(token, origin string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "POST", endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if postStatus("", "") != 401 {
		t.Fatal("允许未授权访问")
	}
	token := start()
	apply(true, certFile, 400) // 无效私钥不能破坏当前入口。
	apply(true, keyFile, 200)  // 在原端口重新加载证书，保留当前授权。
	if postStatus(token, "https://other.invalid") != 403 || postStatus(cli.RunID()+"."+strings.Repeat("0", 64), "") != 401 || postStatus("test", "") != 401 {
		t.Fatal("接受了跨站请求、错误凭据或隧道令牌")
	}
	ai := mcp.NewClient(&mcp.Implementation{Name: "test-ai", Version: "1"}, nil)
	session, err := ai.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &http.Client{Transport: mcpTransport{tr, token}}, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 4 {
		t.Fatalf("工具列表失败 %v", err)
	}
	for _, tool := range tools.Tools {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool.Name, Arguments: map[string]any{}})
		if err != nil || res.IsError || len(res.Content) == 0 {
			t.Fatalf("调用 %s 失败 %v", tool.Name, err)
		}
		b, _ := json.Marshal(res)
		if bytes.Contains(b, []byte(token)) {
			t.Fatal("工具输出泄漏凭据")
		}
		t.Logf("HTTPS 调用 %s 成功", tool.Name)
	}
	for _, args := range []map[string]any{{"device": "other"}, {"command": "other"}} {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_system_info", Arguments: args})
		if err == nil && !res.IsError {
			t.Fatal("允许额外参数")
		}
	}
	status := request("diagnostics", "", panel.URL, 200)
	if bytes.Contains(status, []byte(token)) || !bytes.Contains(status, []byte("list_processes")) {
		t.Fatal("凭据泄漏或缺少审计记录")
	}
	request("diagnostics", `{"action":"stop"}`, panel.URL, 200)
	checkRevoked := func(token string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for postStatus(token, "") != 401 {
			if time.Now().After(deadline) {
				t.Fatal("撤销后凭据仍然有效")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	checkRevoked(token)
	next := start()
	if next == token || postStatus(token, "") != 401 {
		t.Fatal("旧凭据仍可复用")
	}
	apply(false, "", 200)
	waitForURL("")
	apply(true, keyFile, 200)
	waitForURL(endpoint)
	checkRevoked(next)
	next = start()
	cli.Close()
	checkRevoked(next)
}
