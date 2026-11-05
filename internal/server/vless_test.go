package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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
				conf:       &msg.ProxyConf{Name: "vless", Type: "tcp", AppProtocol: appProtocol, RemotePort: remotePort},
				name:       "vless",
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

	listReq := vlessAuthenticatedRequest(http.MethodGet, "https://panel.example.test:8444/api/vless/nodes", nil)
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
	wantURL := "https://panel.example.test:8444/sub/vless/" + cfg.VLESSSubscriptionToken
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

func TestVLESSNodeValidationRejectsMalformedParameters(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.VLESSNode)
	}{
		{"UUID", func(n *config.VLESSNode) { n.UUID = "not-a-uuid" }},
		{"公网地址带端口", func(n *config.VLESSNode) { n.ServerAddress = "proxy.example.com:443" }},
		{"REALITY 公钥", func(n *config.VLESSNode) { n.PublicKey = "invalid" }},
		{"Short ID", func(n *config.VLESSNode) { n.ShortID = "xyz" }},
		{"Flow", func(n *config.VLESSNode) { n.Flow = "unsupported-flow" }},
		{"Fingerprint", func(n *config.VLESSNode) { n.Fingerprint = "unknown" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := testVLESSNode()
			tc.mutate(&node)
			if err := validateVLESSNode(node); err == nil {
				t.Fatalf("非法 %s 应被拒绝", tc.name)
			}
		})
	}
}

func TestVLESSNodeValidationAcceptsRemotePortBoundaries(t *testing.T) {
	for _, port := range []int{1, 65535} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			node := testVLESSNode()
			node.RemotePort = port
			if err := validateVLESSNode(node); err != nil {
				t.Fatalf("边界端口 %d 应有效: %v", port, err)
			}
		})
	}
}

func TestVLESSNodeSaveRejectsInvalidRemotePorts(t *testing.T) {
	for _, port := range []int{0, -1, 65536} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			base := config.DefaultServerConfig()
			d, store := newDashTest(t, base)
			addDashboardSession(d)

			node := testVLESSNode()
			node.RemotePort = port
			payload, err := json.Marshal(vlessNodeSaveRequest{Node: node})
			if err != nil {
				t.Fatal(err)
			}
			req := vlessAuthenticatedRequest(http.MethodPost, "/api/vless/nodes/save", payload)
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("非法远端端口应返回 400，得到 %d: %s", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), "请先选择在线的 VLESS + REALITY TCP 隧道") {
				t.Fatalf("错误信息应提示先选择在线固定端口隧道: %s", w.Body.String())
			}
			if got := store.Get(); len(got.VLESSNodes) != 0 || got.VLESSSubscriptionToken != "" {
				t.Fatalf("非法端口不应写入节点或订阅令牌: %+v", got)
			}
		})
	}
}

func TestAvailableVLESSProxiesRejectsOutOfRangePorts(t *testing.T) {
	d, _ := newDashTest(t, config.DefaultServerConfig())
	addTestVLESSProxy(d, "vless-reality-tcp", 65536)
	if got := d.availableVLESSProxies(); len(got) != 0 {
		t.Fatalf("超出 1-65535 的远端端口不应作为 VLESS 可选隧道返回: %+v", got)
	}
}

func TestVLESSShareLinkSupportsIPv6ServerAddress(t *testing.T) {
	node := testVLESSNode()
	node.ServerAddress = "2001:db8::1"
	link, err := buildVLESSShareLink(node)
	if err != nil {
		t.Fatalf("IPv6 地址应支持: %v", err)
	}
	if !strings.Contains(link, "@[2001:db8::1]:14443") {
		t.Fatalf("IPv6 节点地址未正确加方括号: %s", link)
	}
}

func TestVLESSSubscriptionRotateInvalidatesPreviousURL(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.VLESSNodes = []config.VLESSNode{testVLESSNode()}
	cfg.VLESSSubscriptionToken = strings.Repeat("a", 64)
	d, store := newDashTest(t, cfg)
	addDashboardSession(d)

	req := vlessAuthenticatedRequest(http.MethodPost, "https://panel.example.test/api/vless/subscription/rotate", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("轮换订阅令牌失败: %d %s", w.Code, w.Body.String())
	}
	var response struct {
		SubscriptionURL string `json:"subscriptionUrl"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	rotated := store.Get().VLESSSubscriptionToken
	if rotated == cfg.VLESSSubscriptionToken || len(rotated) != 64 {
		t.Fatalf("订阅令牌没有正确轮换: %q", rotated)
	}
	if response.SubscriptionURL != "https://panel.example.test/sub/vless/"+rotated {
		t.Fatalf("新订阅 URL 不正确: %q", response.SubscriptionURL)
	}

	oldResponse := httptest.NewRecorder()
	d.Handler().ServeHTTP(oldResponse, httptest.NewRequest(http.MethodGet, "/sub/vless/"+cfg.VLESSSubscriptionToken, nil))
	if oldResponse.Code != http.StatusNotFound {
		t.Fatalf("旧令牌应立即失效，得到 %d", oldResponse.Code)
	}
	newResponse := httptest.NewRecorder()
	d.Handler().ServeHTTP(newResponse, httptest.NewRequest(http.MethodGet, "/sub/vless/"+rotated, nil))
	if newResponse.Code != http.StatusOK {
		t.Fatalf("新令牌应可拉取订阅，得到 %d: %s", newResponse.Code, newResponse.Body.String())
	}
}

func TestDeletingLastVLESSNodeRevokesSubscription(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.VLESSNodes = []config.VLESSNode{testVLESSNode()}
	cfg.VLESSSubscriptionToken = strings.Repeat("c", 64)
	d, store := newDashTest(t, cfg)
	addDashboardSession(d)

	req := vlessAuthenticatedRequest(http.MethodPost, "/api/vless/nodes/delete?name=primary", nil)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("删除节点失败: %d %s", w.Code, w.Body.String())
	}
	got := store.Get()
	if len(got.VLESSNodes) != 0 || got.VLESSSubscriptionToken != "" {
		t.Fatalf("删除最后一个节点后应清空节点和令牌: %+v", got)
	}
}

func TestVLESSUUIDEndpointGeneratesVersionFourUUID(t *testing.T) {
	d, _ := newDashTest(t, config.DefaultServerConfig())
	addDashboardSession(d)
	req := vlessAuthenticatedRequest(http.MethodPost, "/api/vless/uuid", nil)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("生成 UUID 失败: %d %s", w.Code, w.Body.String())
	}
	var response struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !validVLESSUUID(response.UUID) || response.UUID[14] != '4' ||
		!strings.ContainsRune("89ab", rune(response.UUID[19])) {
		t.Fatalf("生成的 UUID 不是 RFC 4122 v4: %q", response.UUID)
	}
}

func TestLoginCookieSecureWhenBehindHTTPSReverseProxy(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.DashboardUser = "admin"
	cfg.DashboardPwd = "password"
	d, _ := newDashTest(t, cfg)
	body := []byte(`{"user":"admin","pwd":"password"}`)
	req := httptest.NewRequest(http.MethodPost, "http://panel.example.test/api/login", bytes.NewReader(body))
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("登录失败: %d %s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("HTTPS 反向代理下会话 Cookie 应同时设置 Secure 和 HttpOnly: %+v", cookies)
	}
}

func TestVLESSManagementEndpointsRequireDashboardSession(t *testing.T) {
	d, _ := newDashTest(t, config.DefaultServerConfig())
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/vless/nodes"},
		{http.MethodPost, "/api/vless/nodes/save"},
		{http.MethodPost, "/api/vless/nodes/delete?name=primary"},
		{http.MethodPost, "/api/vless/subscription/rotate"},
		{http.MethodPost, "/api/vless/uuid"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("未登录的 VLESS 管理请求应返回 401，得到 %d: %s", w.Code, w.Body.String())
			}
		})
	}
}
