package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/msg"
)

const testVLESSUUID = "00000000-0000-4000-8000-000000000001"
const testVLESSPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func testVLESSNode() config.VLESSNode {
	return config.VLESSNode{
		Name:          "primary",
		ServerAddress: "203.0.113.10",
		RemotePort:    14443,
		UUID:          testVLESSUUID,
		Flow:          "xtls-rprx-vision",
		ServerName:    "www.example.com",
		PublicKey:     testVLESSPublicKey,
		ShortID:       "0123456789abcdef",
		Fingerprint:   "chrome",
		SpiderX:       "/",
		Enabled:       true,
	}
}

func addTestVLESSProxy(d *Dashboard, appProtocol string, remotePort int) {
	ctl := &Control{
		server: d.server,
		runID:  "vless-test-run",
		info:   &msg.Message{Hostname: "vless-test-client"},
		proxies: map[string]*Proxy{
			"vless": {
				conf: &msg.ProxyConf{Name: "vless", Type: "tcp", AppProtocol: appProtocol, RemotePort: remotePort},
				name: "vless",
				remotePort: remotePort,
				remoteAddr: "203.0.113.10:14443",
			},
		},
		closed: make(chan struct{}),
	}
	for _, proxy := range ctl.proxies {
		proxy.ctl = ctl
	}
	d.server.Hub().Register(ctl)
}

func addDashboardSession(d *Dashboard) {
	d.sessMu.Lock()
	d.sessions["vless-test-session"] = time.Now().Add(time.Hour)
	d.sessMu.Unlock()
}

func vlessAuthenticatedRequest(method, target string, body []byte) *http.Request {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "tunnel_srv_sess", Value: "vless-test-session"})
	return req
}

func TestVLESSNodeSaveAndSubscription(t *testing.T) {
	base := config.DefaultServerConfig()
	base.DashboardUser = "admin"
	base.DashboardPwd = "pwd"
	base.Token = "client-token"
	d, store := newDashTest(t, base)
	addDashboardSession(d)
	addTestVLESSProxy(d, "vless-reality-tcp", 14443)

	payload, err := json.Marshal(vlessNodeSaveRequest{Node: testVLESSNode()})
	if err != nil {
		t.Fatal(err)
	}
	req := vlessAuthenticatedRequest(http.MethodPost, "http://panel.example.test/api/vless/nodes/save", payload)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("保存节点失败: status=%d body=%s", w.Code, w.Body.String())
	}
	cfg := store.Get()
	if len(cfg.VLESSNodes) != 1 || cfg.VLESSSubscriptionToken == "" {
		t.Fatalf("节点或订阅令牌未保存: %+v", cfg)
	}
	if len(cfg.VLESSSubscriptionToken) != 64 {
		t.Fatalf("订阅令牌应有 256 bit 随机熵（64 位十六进制），得到长度 %d", len(cfg.VLESSSubscriptionToken))
	}

	listReq := vlessAuthenticatedRequest(http.MethodGet, "https://panel.example.test/api/vless/nodes", nil)
	listReq.Header.Set("X-Forwarded-Proto", "https")
	listW := httptest.NewRecorder()
	d.Handler().ServeHTTP(listW, listReq)
	if listW.Code != http.StatusOK {
		t.Fatalf("读取节点失败: status=%d body=%s", listW.Code, listW.Body.String())
	}
	var list struct {
		SubscriptionURL string `json:"subscriptionUrl"`
		Nodes           []struct {
			ShareLink string `json:"shareLink"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(listW.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	wantURL := "https://panel.example.test/sub/vless/" + cfg.VLESSSubscriptionToken
	if list.SubscriptionURL != wantURL {
		t.Fatalf("订阅 URL 不正确: got=%q want=%q", list.SubscriptionURL, wantURL)
	}
	if len(list.Nodes) != 1 || !strings.HasPrefix(list.Nodes[0].ShareLink, "vless://"+testVLESSUUID+"@") {
		t.Fatalf("分享链接不正确: %+v", list.Nodes)
	}

	subReq := httptest.NewRequest(http.MethodGet, "http://panel.example.test/sub/vless/"+cfg.VLESSSubscriptionToken, nil)
	subW := httptest.NewRecorder()
	d.Handler().ServeHTTP(subW, subReq)
	if subW.Code != http.StatusOK {
		t.Fatalf("拉取订阅失败: status=%d body=%s", subW.Code, subW.Body.String())
	}
	if subW.Header().Get("Cache-Control") == "" || subW.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("订阅响应缺少安全缓存或内容类型头: %+v", subW.Header())
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(subW.Body.String()))
	if err != nil {
		t.Fatalf("订阅内容不是标准 Base64: %v", err)
	}
	if !strings.Contains(string(decoded), "vless://"+testVLESSUUID+"@203.0.113.10:14443") {
		t.Fatalf("订阅内容缺少 VLESS 节点: %s", decoded)
	}
	parsed, err := url.Parse(list.Nodes[0].ShareLink)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("security") != "reality" || parsed.Query().Get("pbk") != testVLESSPublicKey ||
		parsed.Query().Get("sni") != "www.example.com" || parsed.Query().Get("flow") != "xtls-rprx-vision" {
		t.Fatalf("分享链接缺少 REALITY 参数: %s", list.Nodes[0].ShareLink)
	}
}

func TestVLESSSubscriptionRejectsInvalidTokenAndMethod(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.VLESSSubscriptionToken = strings.Repeat("a", 64)
	cfg.VLESSNodes = []config.VLESSNode{testVLESSNode()}
	d, _ := newDashTest(t, cfg)

	invalid := httptest.NewRecorder()
	d.Handler().ServeHTTP(invalid, httptest.NewRequest(http.MethodGet, "/sub/vless/wrong", nil))
	if invalid.Code != http.StatusNotFound {
		t.Fatalf("错误订阅令牌应返回 404，得到 %d", invalid.Code)
	}

	method := httptest.NewRecorder()
	d.Handler().ServeHTTP(method, httptest.NewRequest(http.MethodPost, "/sub/vless/"+cfg.VLESSSubscriptionToken, nil))
	if method.Code != http.StatusMethodNotAllowed {
		t.Fatalf("订阅端点只允许 GET，得到 %d", method.Code)
	}
}

func TestVLESSNodeSaveRequiresMatchingActiveTemplate(t *testing.T) {
	base := config.DefaultServerConfig()
	d, _ := newDashTest(t, base)
	addDashboardSession(d)
	addTestVLESSProxy(d, "ssh", 14443)

	payload, _ := json.Marshal(vlessNodeSaveRequest{Node: testVLESSNode()})
	req := vlessAuthenticatedRequest(http.MethodPost, "/api/vless/nodes/save", payload)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非 VLESS 模板不应关联订阅，得到 %d: %s", w.Code, w.Body.String())
	}
}

func TestVLESSConfigAPIDoesNotExposeNodeSecrets(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.DashboardPwd = "pwd"
	cfg.Token = "client-token"
	cfg.VLESSSubscriptionToken = strings.Repeat("b", 64)
	cfg.VLESSNodes = []config.VLESSNode{testVLESSNode()}
	d, _ := newDashTest(t, cfg)
	addDashboardSession(d)

	req := vlessAuthenticatedRequest(http.MethodGet, "/api/config", nil)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("读取服务端配置失败: %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, testVLESSUUID) || strings.Contains(body, cfg.VLESSSubscriptionToken) {
		t.Fatalf("通用配置接口不应返回 VLESS UUID 或订阅令牌: %s", body)
	}
	if strings.Contains(body, "vlessNodes") || strings.Contains(body, "vlessSubscriptionToken") {
		t.Fatalf("通用配置接口不应包含 VLESS 订阅字段: %s", body)
	}
}
