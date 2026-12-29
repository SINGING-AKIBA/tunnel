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
	"tunnel/internal/diagnostics"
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

// 使用独立的 HTTPS 和控制连接证书，测试进程不运行 tunnel-mcp。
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
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	postStatus := func(t *testing.T, token, origin string) int {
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
	if postStatus(t, "", "") != 401 {
		t.Fatal("允许未授权访问")
	}
	token := start()
	apply(true, certFile, 400) // 无效私钥不能破坏当前入口。
	apply(true, keyFile, 200)  // 在原端口重新加载证书，保留当前授权。
	if postStatus(t, token, "https://other.invalid") != 403 || postStatus(t, cli.RunID()+"."+strings.Repeat("0", 64), "") != 401 || postStatus(t, "test", "") != 401 {
		t.Fatal("接受了跨站请求、错误凭据或隧道令牌")
	}
	ai := mcp.NewClient(&mcp.Implementation{Name: "test-ai", Version: "1"}, nil)
	session, err := ai.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &http.Client{Transport: mcpTransport{tr, token}}, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != len(diagnostics.Tasks)+2 {
		t.Fatalf("工具列表失败 %v", err)
	}
	for _, tool := range tools.Tools {
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Fatalf("未标记只读工具 %s", tool.Name)
		}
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
	checkRevoked := func(t *testing.T, token string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for postStatus(t, token, "") != 401 {
			if time.Now().After(deadline) {
				t.Fatal("撤销后凭据仍然有效")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	checkRevoked(t, token)
	next := start()
	if next == token || postStatus(t, token, "") != 401 {
		t.Fatal("旧凭据仍可复用")
	}
	apply(false, "", 200)
	waitForURL("")
	apply(true, keyFile, 200)
	waitForURL(endpoint)
	checkRevoked(t, next)
	t.Run("设备独立授权与永久恢复", func(t *testing.T) {
		testMCPDevices(t, cli.Config(), endpoint, tr, checkRevoked)
	})
	t.Run("五台设备批量运维", func(t *testing.T) {
		testMCPMaintenance(t, cli.Config(), endpoint, tr)
	})
	next = start()
	cli.Close()
	checkRevoked(t, next)
}

func testMCPDevices(t *testing.T, cfg config.ClientConfig, endpoint string, tr http.RoundTripper, checkRevoked func(*testing.T, string)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	open := func(store *config.Store[config.ClientConfig]) (*client.Client, func(string, int) []byte) {
		t.Helper()
		c := client.New(store)
		t.Cleanup(c.Close)
		go c.Run()
		waitStatus(t, c, client.StatusOnline, 10*time.Second)
		p, request := diagnosticPanel(t, c)
		request("login", `{"user":"admin","pwd":"test"}`, p.URL, 200)
		return c, func(body string, code int) []byte { return request("diagnostics", body, p.URL, code) }
	}
	connect := func(token string) *mcp.ClientSession {
		t.Helper()
		ai := mcp.NewClient(&mcp.Implementation{Name: "test-ai", Version: "1"}, nil)
		session, err := ai.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &http.Client{Transport: mcpTransport{tr, token}}, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		return session
	}
	extract := func(data []byte) string {
		t.Helper()
		var grant struct{ Bearer string }
		if json.Unmarshal(data, &grant) != nil || grant.Bearer == "" {
			t.Fatal("缺少一次性凭据")
		}
		return grant.Bearer
	}
	first := newCliStore(t, cfg)
	c1, p1 := open(first)
	c2, p2 := open(newCliStore(t, cfg))
	p1(`{"action":"startPublic","password":"test","duration":"permanent"}`, 400)
	p1(`{"action":"startPublic","password":"test","duration":"permanent","confirmPermanent":true,"allowDNSRequest":true}`, 400)
	p1(`{"action":"startPublic","password":"test","duration":"-1h"}`, 400)
	p1(`{"action":"startPublic","password":"test","command":"anything"}`, 400)
	a := extract(p1(`{"action":"startPublic","password":"test","duration":"permanent","displayName":"上海","confirmPermanent":true}`, 200))
	b := extract(p2(`{"action":"startPublic","password":"test","duration":"15m","displayName":"办公","allowDNSRequest":true}`, 200))
	record, err := os.ReadFile(first.Path() + ".mcp-readonly.json")
	if err != nil || bytes.Contains(record, []byte(a)) || !bytes.Contains(record, []byte(diagnostics.GrantHash(a))) {
		t.Fatal("持久记录必须只包含凭据摘要和绑定信息")
	}
	call := func(s *mcp.ClientSession, name string, args map[string]any, ok bool) string {
		t.Helper()
		result, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if ok != (err == nil && result != nil && !result.IsError) {
			t.Fatalf("调用 %s 预期成功 %t, 错误 %v", name, ok, err)
		}
		if !ok {
			return ""
		}
		out, _ := json.Marshal(result.StructuredContent)
		return string(out)
	}
	ai := connect(a + "~" + b)
	listing, err := ai.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	foundRequest := false
	for _, tool := range listing.Tools {
		if tool.Name == "request_dns_flush" {
			foundRequest = true
			if tool.Annotations != nil && tool.Annotations.ReadOnlyHint {
				t.Fatal("刷新申请被错误标记为只读")
			}
		}
	}
	if !foundRequest {
		t.Fatal("缺少可用的 DNS 刷新申请工具")
	}
	assertList := func(s *mcp.ClientSession, names ...string) {
		t.Helper()
		data := call(s, "list_devices", map[string]any{}, true)
		var list struct{ Devices []string }
		if json.Unmarshal([]byte(data), &list) != nil || strings.Join(names, ",") != strings.Join(list.Devices, ",") {
			t.Fatalf("设备列表不匹配 %v", list.Devices)
		}
	}
	const sh, office = "上海 #1", "办公 #2"
	assertList(ai, sh, office)
	assertList(connect(a), "上海")
	call(ai, "get_system_info", map[string]any{}, false)
	call(ai, "get_system_info", map[string]any{"device": "未授权"}, false)
	call(ai, "get_system_info", map[string]any{"device": "办公"}, false)
	call(ai, "get_system_info", map[string]any{"device": office, "command": "anything"}, false)
	call(ai, "get_system_info", map[string]any{"device": sh}, true)
	call(ai, "request_dns_flush", map[string]any{"device": sh}, false)
	call(ai, "request_dns_flush", map[string]any{"device": office}, true)
	var st diagnostics.Status
	if json.Unmarshal(p2("", 200), &st) != nil || st.PendingDNS == nil || st.PendingDNS.ID == "" {
		t.Fatal("未产生确认请求")
	}
	approve := fmt.Sprintf(`{"action":"approveDNS","requestId":%q,"password":"test"}`, st.PendingDNS.ID)
	p2(strings.Replace(approve, "test", "wrong", 1), 403)
	p2(fmt.Sprintf(`{"action":"denyDNS","requestId":%q}`, st.PendingDNS.ID), 200)
	p2(approve, 409)
	if !strings.Contains(call(ai, "get_dns_flush_status", map[string]any{"device": office}, true), "已拒绝") {
		t.Fatal("没有反馈拒绝结果")
	}
	c1.Close()
	waitFor := func(ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatal("等待授权状态超时")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitFor(func() bool { return !strings.Contains(call(ai, "list_devices", map[string]any{}, true), "上海") })
	assertList(ai, office)
	call(ai, "get_vpn_status", map[string]any{}, false)
	call(ai, "get_vpn_status", map[string]any{"device": sh}, false)
	c1, p1 = open(first)
	waitFor(func() bool { return bytes.Contains(p1("", 200), []byte(`"confirmed":true`)) })
	assertList(ai, sh, office)
	call(ai, "get_vpn_status", map[string]any{"device": sh}, true)
	before := c1.RunID()
	c1.Reload()
	waitFor(func() bool {
		return c1.RunID() != "" && c1.RunID() != before && bytes.Contains(p1("", 200), []byte(`"confirmed":true`))
	})
	assertList(connect(a), "上海")
	// 新进程已经登录而上一次连接还在服务端时，不抢占旧连接。旧连接退出后恢复一次。
	nextClient, nextPanel := open(first)
	waitFor(func() bool { return bytes.Contains(nextPanel("", 200), []byte("等待旧连接释放")) })
	if bytes.Contains(nextPanel("", 200), []byte(`"confirmed":true`)) {
		t.Fatal("重复登记了同一授权")
	}
	c1.Close()
	c1, p1 = nextClient, nextPanel
	waitFor(func() bool { return bytes.Contains(p1("", 200), []byte(`"confirmed":true`)) })
	assertList(connect(a), "上海")
	p1(`{"action":"stop"}`, 200)
	c1.Close()
	_, p1 = open(first)
	if bytes.Contains(p1("", 200), []byte(`"remembered":true`)) {
		t.Fatal("已撤销的授权被恢复")
	}
	assertList(ai, office)
	call(ai, "get_system_info", map[string]any{"device": office}, true)
	before = c2.RunID()
	c2.Reload()
	waitFor(func() bool { return c2.RunID() != "" && c2.RunID() != before && c2.Status() == client.StatusOnline })
	if data := p2("", 200); bytes.Contains(data, []byte(`"confirmed":true`)) || bytes.Contains(data, []byte(`"remembered":true`)) {
		t.Fatal("临时授权在重连后恢复")
	}
	checkRevoked(t, b)
	checkRevoked(t, a+"~"+b)
}
