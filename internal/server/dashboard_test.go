package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tunnel/internal/config"
)

// newDashTest 构造一个只用于面板 API 测试的 Dashboard（不启动监听）。
func newDashTest(t *testing.T, cfg config.ServerConfig) (*Dashboard, *config.Store[config.ServerConfig]) {
	t.Helper()
	if cfg.WireGuardStatePath == "wireguard-state.json" {
		cfg.WireGuardStatePath = filepath.Join(t.TempDir(), "wireguard-state.json")
	}
	store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), config.DefaultServerConfig)
	if err != nil {
		t.Fatalf("创建配置存储失败: %v", err)
	}
	if err := store.Set(cfg); err != nil {
		t.Fatalf("写入初始配置失败: %v", err)
	}
	return NewDashboard(New(store)), store
}

func TestControlFingerprintRequiresAdminAndSameOrigin(t *testing.T) {
	cfg := config.DefaultServerConfig()
	dir := t.TempDir()
	cfg.ControlTLSCertPath = filepath.Join(dir, "control-cert.pem")
	cfg.ControlTLSKeyPath = filepath.Join(dir, "control-key.pem")
	d, _ := newDashTest(t, cfg)
	d.sessions["admin"] = time.Now().Add(time.Hour)
	const origin = "https://panel.example.test"
	for _, tc := range []struct {
		method string
		from   string
		auth   bool
		want   int
	}{
		{http.MethodPost, origin, false, http.StatusUnauthorized},
		{http.MethodGet, origin, true, http.StatusMethodNotAllowed},
		{http.MethodPost, "https://other.example.test", true, http.StatusForbidden},
		{http.MethodPost, origin, true, http.StatusOK},
	} {
		req := httptest.NewRequest(tc.method, origin+"/api/control/fingerprint", nil)
		req.Header.Set("Origin", tc.from)
		if tc.auth {
			req.AddCookie(&http.Cookie{Name: "tunnel_srv_sess", Value: "admin"})
		}
		rec := httptest.NewRecorder()
		d.mux.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("请求 %+v 返回 %d", tc, rec.Code)
		}
		if tc.want != http.StatusOK {
			if _, err := os.Stat(cfg.ControlTLSKeyPath); !os.IsNotExist(err) {
				t.Fatal("拒绝请求时不应创建控制证书")
			}
			continue
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		pin := body["controlFingerprint"]
		if _, err := hex.DecodeString(pin); err != nil || len(pin) != 64 || pin != d.server.ControlTLSFingerprint() ||
			len(body) != 1 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("应只返回有效的控制指纹并禁止缓存")
		}
	}
}

// postConfig 以已登录会话提交配置，返回响应。
func postConfig(t *testing.T, d *Dashboard, payload map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	d.sessMu.Lock()
	d.sessions["test-sess"] = time.Now().Add(time.Hour)
	d.sessMu.Unlock()

	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("序列化请求体失败: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "tunnel_srv_sess", Value: "test-sess"})
	w := httptest.NewRecorder()
	d.handleConfig(w, req)
	return w
}

func timeNowAddHour() (t time.Time) { return time.Now().Add(time.Hour) }

// TestConfigVhostPorts 面板必须能保存 vhost 监听端口：
// 这两个端口只在 Server.Run() 启动时读一次，改了要提示重启。
func TestConfigVhostPorts(t *testing.T) {
	base := config.DefaultServerConfig()
	base.DashboardPwd = "pwd"
	base.DashboardUser = "admin"
	base.BindPort = 7000
	base.DashboardPort = 7500

	payload := func(vhostHTTP, vhostHTTPS int) map[string]any {
		return map[string]any{
			"bindAddr":       "0.0.0.0",
			"bindPort":       7000,
			"dashboardAddr":  "127.0.0.1",
			"dashboardPort":  7500,
			"dashboardUser":  "admin",
			"dashboardPwd":   "********",
			"token":          "********",
			"subDomainHost":  "3cgroup.cn",
			"allowPorts":     "10000-60000",
			"logLevel":       "info",
			"vhostHttpPort":  vhostHTTP,
			"vhostHttpsPort": vhostHTTPS,
		}
	}

	t.Run("保存并提示重启", func(t *testing.T) {
		d, store := newDashTest(t, base)
		w := postConfig(t, d, payload(8080, 0))
		if w.Code != http.StatusOK {
			t.Fatalf("期望 200，得到 %d: %s", w.Code, w.Body.String())
		}
		var res struct {
			OK          bool `json:"ok"`
			NeedRestart bool `json:"needRestart"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("解析响应失败: %v", err)
		}
		if !res.OK || !res.NeedRestart {
			t.Fatalf("期望 ok+needRestart，得到 %+v", res)
		}
		got := store.Get()
		if got.VhostHTTPPort != 8080 || got.VhostHTTPSPort != 0 {
			t.Fatalf("vhost 端口未落盘: %+v", got)
		}
		// 占位符不能把口令覆盖掉
		if got.DashboardPwd != "pwd" || got.Token != base.Token {
			t.Fatalf("口令/令牌被占位符覆盖: pwd=%q token=%q", got.DashboardPwd, got.Token)
		}
	})

	t.Run("端口不变不提示重启", func(t *testing.T) {
		d, _ := newDashTest(t, base)
		w := postConfig(t, d, payload(0, 0))
		if w.Code != http.StatusOK {
			t.Fatalf("期望 200，得到 %d", w.Code)
		}
		if bytes.Contains(w.Body.Bytes(), []byte(`"needRestart":true`)) {
			t.Fatalf("端口没变却提示重启: %s", w.Body.String())
		}
	})

	t.Run("非法端口被拒", func(t *testing.T) {
		d, store := newDashTest(t, base)
		for _, tc := range []struct {
			name        string
			http, https int
		}{
			{"HTTP 越界", 70000, 0},
			{"HTTPS 越界", 0, 70000},
			{"HTTP 负数", -1, 0},
		} {
			w := postConfig(t, d, payload(tc.http, tc.https))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s: 期望 400，得到 %d", tc.name, w.Code)
			}
		}
		if store.Get().VhostHTTPPort != 0 {
			t.Fatal("非法请求不应写入配置")
		}
	})
}

func TestConfigCanToggleWireGuardApprovalPolicy(t *testing.T) {
	base := config.DefaultServerConfig()
	base.DashboardPwd = "pwd"
	d, store := newDashTest(t, base)
	payload := map[string]any{
		"bindAddr": "0.0.0.0", "bindPort": 7000,
		"dashboardAddr": "127.0.0.1", "dashboardPort": 7500,
		"dashboardUser": "admin", "dashboardPwd": "********", "token": "********",
		"allowPorts": base.AllowPorts, "logLevel": "info",
		"wireguardRequireApproval": true,
	}
	w := postConfig(t, d, payload)
	if w.Code != http.StatusOK {
		t.Fatalf("enable approval status = %d body=%s", w.Code, w.Body.String())
	}
	if !store.Get().WireGuardRequireApproval {
		t.Fatal("WireGuard approval policy was not persisted")
	}
	payload["wireguardRequireApproval"] = false
	w = postConfig(t, d, payload)
	if w.Code != http.StatusOK {
		t.Fatalf("disable approval status = %d body=%s", w.Code, w.Body.String())
	}
	if store.Get().WireGuardRequireApproval {
		t.Fatal("WireGuard approval policy should be disabled")
	}

	// A pre-existing dashboard client that omits the new optional field must
	// not silently turn off a policy already enabled by the administrator.
	legacyBase := config.DefaultServerConfig()
	legacyBase.DashboardPwd = "pwd"
	legacyBase.WireGuardRequireApproval = true
	legacyDashboard, legacyStore := newDashTest(t, legacyBase)
	legacyPayload := map[string]any{
		"bindAddr": "0.0.0.0", "bindPort": 7000,
		"dashboardAddr": "127.0.0.1", "dashboardPort": 7500,
		"dashboardUser": "admin", "dashboardPwd": "********", "token": "********",
		"allowPorts": legacyBase.AllowPorts, "logLevel": "info",
	}
	if response := postConfig(t, legacyDashboard, legacyPayload); response.Code != http.StatusOK {
		t.Fatalf("legacy config update status = %d body=%s", response.Code, response.Body.String())
	}
	if !legacyStore.Get().WireGuardRequireApproval {
		t.Fatal("legacy config update must preserve WireGuard approval policy")
	}
}

func TestConfigRejectsInvalidAllowPorts(t *testing.T) {
	base := config.DefaultServerConfig()
	base.DashboardPwd = "pwd"
	base.Token = "token"
	d, store := newDashTest(t, base)

	for _, spec := range []string{"abc", "1000,,2000", "3000-2000", "0", "65536", "1-999999999", "1000-x"} {
		payload := map[string]any{
			"bindAddr": "0.0.0.0", "bindPort": 7000,
			"dashboardAddr": "127.0.0.1", "dashboardPort": 7500,
			"dashboardUser": "admin", "dashboardPwd": "********", "token": "********",
			"allowPorts": spec, "logLevel": "info",
		}
		w := postConfig(t, d, payload)
		if w.Code != http.StatusBadRequest {
			t.Errorf("allowPorts=%q: 期望 400，得到 %d: %s", spec, w.Code, w.Body.String())
		}
	}
	if got := store.Get().AllowPorts; got != base.AllowPorts {
		t.Fatalf("非法 allowPorts 不应写入配置，得到 %q", got)
	}
}

func TestWireGuardManagementRoutesMounted(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.DashboardUser = "admin"
	cfg.DashboardPwd = "pwd"
	d, _ := newDashTest(t, cfg)

	request := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if authenticated {
			d.sessMu.Lock()
			d.sessions["test-sess"] = time.Now().Add(time.Hour)
			d.sessMu.Unlock()
			req.AddCookie(&http.Cookie{Name: "tunnel_srv_sess", Value: "test-sess"})
		}
		response := httptest.NewRecorder()
		d.mux.ServeHTTP(response, req)
		return response
	}

	if got := request(http.MethodGet, "/api/wireguard/enrollments", "", false).Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated enrollment request status = %d, want %d", got, http.StatusUnauthorized)
	}
	if got := request(http.MethodGet, "/api/wireguard/enrollments", "", true).Code; got != http.StatusOK {
		t.Fatalf("enrollment list status = %d, want %d", got, http.StatusOK)
	}
	if got := request(http.MethodGet, "/api/wireguard/audit?limit=10", "", true).Code; got != http.StatusOK {
		t.Fatalf("audit list status = %d, want %d", got, http.StatusOK)
	}
	if got := request(http.MethodPost, "/api/wireguard/enrollments/cleanup", "", true).Code; got != http.StatusOK {
		t.Fatalf("enrollment cleanup status = %d, want %d", got, http.StatusOK)
	}

	quota := `{"maxDevices":3,"maxReceiveBytes":1000,"maxTransmitBytes":2000}`
	if got := request(http.MethodPut, "/api/wireguard/users/alice", quota, true).Code; got != http.StatusOK {
		t.Fatalf("set user quota status = %d, want %d", got, http.StatusOK)
	}
	if got := request(http.MethodGet, "/api/wireguard/users/alice", "", true).Code; got != http.StatusOK {
		t.Fatalf("get user quota status = %d, want %d", got, http.StatusOK)
	}
}
