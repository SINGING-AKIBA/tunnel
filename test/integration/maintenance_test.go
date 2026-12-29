package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
)

// 五台独立客户端共用一个 HTTPS 入口。只在回环地址测试本机页面，不触发系统安装器。
func testMCPMaintenance(t *testing.T, cfg config.ClientConfig, endpoint string, tr http.RoundTripper) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	type report struct {
		Devices []struct {
			Device string
			Tasks  []msg.MaintenanceItem
			Error  string
		}
	}
	var clients []*client.Client
	var tokens, names, runs []string
	var previousAddress string
	for i := range 5 {
		label := fmt.Sprintf("测试%d", i+1)
		page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, label) }))
		t.Cleanup(page.Close)
		p := &msg.ProxyConf{Name: "网站", Type: "tcp", AppProtocol: "web-http", LocalIP: "127.0.0.1", LocalPort: page.Listener.Addr().(*net.TCPAddr).Port}
		if i == 4 {
			p.RemotePort = cfg.ServerPort
		} // 已占用，只有该设备应失败。
		cfg.Proxies = []*msg.ProxyConf{p}
		if i == 0 {
			old := *p
			old.Name, old.RemotePort, old.Enabled = "旧网站", freePort(t), true
			cfg.Proxies = append(cfg.Proxies, &old)
		}
		c := client.New(newCliStore(t, cfg))
		t.Cleanup(c.Close)
		go c.Run()
		waitStatus(t, c, client.StatusOnline, 5*time.Second)
		if i == 0 {
			waitProxyOnline(t, c, "旧网站", 5*time.Second)
			for _, st := range c.ProxyStatuses() {
				if st.Name == "旧网站" {
					previousAddress = st.RemoteAddr
				}
			}
			if previousAddress == "" {
				t.Fatal("缺少原映射地址")
			}
		}
		panel, req := diagnosticPanel(t, c)
		req("login", `{"user":"admin","pwd":"test"}`, panel.URL, 200)
		var st struct {
			Options struct{ Mappings []struct{ Key string } } `json:"maintenanceOptions"`
		}
		if json.Unmarshal(req("diagnostics", "", panel.URL, 200), &st) != nil || len(st.Options.Mappings) != len(cfg.Proxies) {
			t.Fatal("本机面板未列出映射选项")
		}
		choices := []map[string]string{{"kind": "enable_mapping", "target": st.Options.Mappings[0].Key}}
		if i == 0 {
			choices = append(choices, map[string]string{"kind": "disable_mapping", "target": st.Options.Mappings[1].Key})
		}
		raw, _ := json.Marshal(choices)
		body := fmt.Sprintf(`{"action":"startPublic","displayName":%q,"password":"test","duration":"15m","allowMaintenance":true,"confirmMaintenance":true,"tasks":%s}`, label, raw)
		if i == 0 {
			req("diagnostics", strings.Replace(body, "15m", "permanent", 1), panel.URL, 400)
			req("diagnostics", strings.Replace(body, `"confirmMaintenance":true`, `"confirmMaintenance":false`, 1), panel.URL, 400)
		}
		var response struct{ Bearer string }
		if json.Unmarshal(req("diagnostics", body, panel.URL, 200), &response) != nil || response.Bearer == "" {
			t.Fatal("本机授权失败")
		}
		tokens = append(tokens, response.Bearer)
		names = append(names, fmt.Sprintf("%s #%d", label, i+1))
		runs = append(runs, c.RunID())
		clients = append(clients, c)
	}
	ai := mcp.NewClient(&mcp.Implementation{Name: "test-fleet", Version: "1"}, nil)
	s, err := ai.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &http.Client{Transport: mcpTransport{tr, strings.Join(tokens, "~")}}, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	call := func(name string, args map[string]any, ok bool) report {
		t.Helper()
		r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if (err == nil && r != nil && !r.IsError) != ok {
			t.Fatalf("调用 %s 预期成功 %t，错误 %v", name, ok, err)
		}
		var result report
		if ok {
			b, _ := json.Marshal(r.StructuredContent)
			if json.Unmarshal(b, &result) != nil || len(result.Devices) == 0 {
				t.Fatal("缺少逐机结果")
			}
			for _, token := range tokens {
				if strings.Contains(string(b), token) {
					t.Fatal("回执泄漏凭据")
				}
			}
		}
		return result
	}
	list := func() report { return call("list_maintenance", map[string]any{"devices": names}, true) }
	initial := list()
	var targets []map[string]any
	for i, d := range initial.Devices {
		if d.Device != names[i] || len(d.Tasks) != len(clients[i].Config().Proxies) {
			t.Fatal("清单与授权不一致")
		}
		var ids []string
		for _, task := range d.Tasks {
			if task.State != "ready" {
				t.Fatal("任务提前执行")
			}
			ids = append(ids, task.ID)
		}
		targets = append(targets, map[string]any{"device": d.Device, "taskIds": ids})
	}
	call("run_maintenance", map[string]any{"targets": targets, "command": "other"}, false)
	call("run_maintenance", map[string]any{"targets": []any{targets[0], targets[0]}}, false)
	bad := call("run_maintenance", map[string]any{"targets": []any{map[string]any{"device": names[0], "taskIds": targets[1]["taskIds"]}}}, true)
	if bad.Devices[0].Error == "" {
		t.Fatal("可跨设备借用任务编号")
	}
	for range 2 {
		call("run_maintenance", map[string]any{"targets": targets}, true)
	}
	time.Sleep(250 * time.Millisecond)
	for tries := 0; ; tries++ {
		res := list()
		if len(res.Devices) != 5 {
			t.Fatal("未返回全部设备")
		}
		done := true
		for i, d := range res.Devices {
			if d.Error != "" || len(d.Tasks) != len(initial.Devices[i].Tasks) {
				t.Fatalf("设备结果异常 %s", d.Error)
			}
			for _, task := range d.Tasks {
				if task.State == "queued" || task.State == "running" {
					done = false
					continue
				}
				if (i == 4 && task.State != "failed") || (i != 4 && task.State != "succeeded") {
					t.Fatalf("第%d台结果不符合预期 %v", i+1, d.Tasks)
				}
			}
		}
		if done {
			break
		}
		if tries > 30 {
			t.Fatal("等待批次超时")
		}
		time.Sleep(250 * time.Millisecond)
	}
	browser := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for i, c := range clients {
		if c.RunID() != runs[i] || c.Config().Proxies[0].Enabled != (i != 4) {
			t.Fatal("意外重连或保存了未生效的状态")
		}
		if i == 4 {
			continue
		}
		if i == 0 {
			if c.Config().Proxies[1].Enabled {
				t.Fatal("未保存停用状态")
			}
			if conn, err := net.DialTimeout("tcp", previousAddress, 2*time.Second); err == nil {
				conn.Close()
				t.Fatal("停用映射后旧端口仍开放")
			}
		}
		var address string
		for _, p := range c.ProxyStatuses() {
			if p.Name == "网站" && p.Online {
				address = p.RemoteAddr
			}
		}
		if address == "" {
			t.Fatal("映射未建立")
		}
		r, err := browser.Get("http://" + address)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if string(data) != fmt.Sprintf("测试%d", i+1) {
			t.Fatal("请求转发到错误设备")
		}
	}
}
