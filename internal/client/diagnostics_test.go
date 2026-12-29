package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/diagnostics"
)

func newDiagnosticTestClient(t *testing.T) *Client {
	t.Helper()
	cfg := config.DefaultClientConfig()
	cfg.DashboardPwd = "panel-test"
	cfg.WireGuardServerFingerprint = strings.Repeat("a", 64)
	store, err := config.NewStore(filepath.Join(t.TempDir(), "test.json"), func() config.ClientConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	c := New(store)
	t.Cleanup(c.Close)
	return c
}

func diagnosticPost(t *testing.T, d *Dashboard, body string, want int) {
	t.Helper()
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7400}
	origin := "http://" + addr.String()
	r := httptest.NewRequest("POST", origin+"/api/diagnostics", strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:3456"
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	d.handleDiagnostics(w, r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, addr)))
	if w.Code != want {
		t.Fatalf("面板返回 %d，期望 %d", w.Code, want)
	}
}

func TestDiagnosticLocalDNSConfirmation(t *testing.T) {
	for _, success := range []bool{true, false} {
		t.Run(fmt.Sprint(success), func(t *testing.T) {
			c := newDiagnosticTestClient(t)
			d := NewDashboard(c)
			calls := 0
			d.flushDNS = func(ctx context.Context) error {
				calls++
				if until, ok := ctx.Deadline(); !ok || time.Until(until) > 8*time.Second {
					t.Error("操作缺少超时")
				}
				if !success {
					return errors.New("系统内部错误信息")
				}
				return nil
			}
			p := diagnostics.Policy{Duration: "15m", AllowDNSRequest: true}
			if _, _, err := c.diagnostics.StartPublic(t.Context(), "https://example.test/mcp", "grant", p); err != nil {
				t.Fatal(err)
			}
			defer c.diagnostics.Stop()
			c.diagnostics.Acknowledge("grant", p, nil)
			result, ok := c.diagnostics.QueryPublic("grant", diagnostics.RequestDNS)
			if !ok || calls != 0 {
				t.Fatal("远程申请不应运行操作")
			}
			id := c.diagnosticStatus().PendingDNS.ID
			if strings.Contains(result.Output, id) {
				t.Fatal("远程结果包含本地确认编号")
			}
			body := fmt.Sprintf(`{"action":"approveDNS","requestId":%q,"password":"panel-test"}`, id)
			diagnosticPost(t, d, strings.Replace(body, "panel-test", "bad", 1), 403)
			diagnosticPost(t, d, strings.Replace(body, id, "wrong", 1), 409)
			diagnosticPost(t, d, body+"{}", 400)
			if calls != 0 {
				t.Fatal("未经有效确认执行操作")
			}
			statusCode, want := 200, "已向系统提交"
			if !success {
				statusCode, want = 409, "失败"
			}
			diagnosticPost(t, d, body, statusCode)
			diagnosticPost(t, d, body, 409)
			status, ok := c.diagnostics.QueryPublic("grant", diagnostics.DNSResult)
			if !ok || calls != 1 || !strings.Contains(status.Output, want) || strings.Contains(status.Output, "内部错误") {
				t.Fatalf("一次性确认结果错误 %q", status.Output)
			}
		})
	}
}

func TestDiagnosticConsentIdentityAndOfflineRevoke(t *testing.T) {
	c := newDiagnosticTestClient(t)
	const url = "https://example.test/mcp"
	cfg := c.Config()
	binding := consentBinding(diagnosticIdentity(cfg), url)
	if binding == "" || consentBinding(diagnosticIdentity(cfg), url+"2") == binding {
		t.Fatal("未绑定公网入口")
	}
	for _, change := range []func(*config.ClientConfig){
		func(x *config.ClientConfig) { x.WireGuardDeviceID = "other" },
		func(x *config.ClientConfig) { x.WireGuardServerFingerprint = "" },
		func(x *config.ClientConfig) { x.ServerPort++ },
		func(x *config.ClientConfig) { x.Token = "other" },
	} {
		other := cfg
		change(&other)
		if binding == consentBinding(diagnosticIdentity(other), url) {
			t.Fatal("身份变更后仍可沿用授权")
		}
	}
	if err := c.diagnosticConsent.Set(diagnosticConsent{Grant: strings.Repeat("a", 64), Binding: binding, DisplayName: "测试机"}); err != nil {
		t.Fatal(err)
	}
	if st := c.diagnosticStatus(); !st.Remembered || st.Address != "" || st.ConsentWarning == "" {
		t.Fatal("离线时未提示已保存的授权")
	}
	stale := New(c.store)
	defer stale.Close()
	saved := stale.savedConsent()
	if saved.Grant == "" {
		t.Fatal("旧进程未读到授权")
	}
	d := NewDashboard(c)
	diagnosticPost(t, d, `{"action":"startPublic","password":"panel-test"}`, 409)
	diagnosticPost(t, d, `{"action":"stop"}`, 200)
	if err := stale.restoreConsent(t.Context(), saved); err != nil {
		t.Fatal("磁盘授权已经撤销，仍在尝试连接")
	}
	next := New(c.store)
	defer next.Close()
	if c.diagnosticStatus().Remembered || next.diagnosticStatus().Remembered {
		t.Fatal("离线撤销后仍留有授权")
	}
}
