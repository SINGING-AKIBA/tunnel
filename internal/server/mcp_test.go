package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/wireguard"
)

func TestMCPConfigFailClosed(t *testing.T) {
	const valid = "https://mcp.example.org/mcp"
	for _, cfg := range []config.ServerConfig{
		{MCPPublicURL: "https://mcp.example.org/", MCPProxyPort: 7790},
		{MCPPublicURL: "http://mcp.example.org/mcp", MCPProxyPort: 7790},
		{MCPPublicURL: valid + "?token=test", MCPProxyPort: 7790},
		{MCPPublicURL: "https://user@mcp.example.org/mcp", MCPProxyPort: 7790},
		{MCPPublicURL: valid},
		{MCPPublicURL: valid, MCPProxyPort: 7790, MCPTLSKeyPath: "key"},
		{MCPProxyPort: 7790},
	} {
		if err := new(Server).startMCP(cfg); err == nil {
			t.Errorf("错误配置被接受 %q", cfg.MCPPublicURL)
		}
	}
}

func TestMCPPublicURLFromPanel(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.org":           "https://example.org/mcp",
		"https://example.org/":          "https://example.org/mcp",
		"example.org:9443":              "https://example.org:9443/mcp",
		"https://example.org:9443/mcp/": "https://example.org:9443/mcp",
		"https://[2001:db8::1]:443/":    "https://[2001:db8::1]/mcp",
	} {
		got, err := parseMCPPublicURL(raw, true, true)
		if err != nil || got.String() != want {
			t.Errorf("补全 %q 得到 %v, %v，期望 %s", raw, got, err, want)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:7461/mcp", "https://example.org/mcp?", "https://example.org/#",
		"https://example.org/mcp#secret", "https://user:secret@example.org/", "example.org/?token=secret",
		"https://example.org/%6dcp", "example.org/other", "example.org:0", "example.org:65536", "example.org:9443:443"} {
		if _, err := parseMCPPublicURL(raw, true, true); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("应拒绝无效地址且不回显凭据，输入 %q，错误 %v", raw, err)
		}
	}
}

func TestMCPProxyRequestValidation(t *testing.T) {
	handler := new(Server).mcpHandler("mcp.example.org", true)
	for _, tc := range []struct {
		path, host, proto, origin string
		want                      int
	}{
		{"/mcp", "mcp.example.org", "https", "", 401},
		{"/mcp", "mcp.example.org", "https", "https://mcp.example.org", 401},
		{"/mcp", "mcp.example.org", "https", "https://other.example.org", 403},
		{"/mcp", "other.example.org", "https", "", 403},
		{"/mcp", "mcp.example.org", "http", "", 403},
		{"/mcp", "mcp.example.org", "", "", 403},
		{"/mcp?token=x", "mcp.example.org", "https", "", 404},
		{"/api/config", "mcp.example.org", "https", "", 404},
	} {
		req := httptest.NewRequest("POST", tc.path, nil)
		req.Host = tc.host
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		req.Header.Set("X-Forwarded-Proto", tc.proto)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%+v got %d", tc, w.Code)
		}
	}
}

func TestMCPRequiresApprovedWireGuardLogin(t *testing.T) {
	dir := t.TempDir()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultServerConfig()
	cfg.Token = "test-only"
	cfg.WireGuardRequireApproval = true
	cfg.WireGuardInterface = "wg-test"
	cfg.WireGuardEndpoint = "vpn.example.org:51820"
	cfg.WireGuardPrivateKeyPath = filepath.Join(dir, "wg.key")
	cfg.ControlTLSCertPath = filepath.Join(dir, "control.pem")
	cfg.ControlTLSKeyPath = filepath.Join(dir, "control.key")
	cfg.MCPPublicURL = "https://mcp.example.org/mcp"
	if err := os.WriteFile(cfg.WireGuardPrivateKeyPath, []byte(key.String()), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := config.NewStore("", func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	reg, err := wireguard.NewRegistry("", cfg.WireGuardIPv4Pool, "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: store, wireguardBackend: &captureWireGuardBackend{}, wireguardRegistry: reg, ctlHub: newControlHub()}
	s.mcp.active.Store(&mcpEndpoint{url: cfg.MCPPublicURL})
	_, invite, err := reg.CreateEnrollment("alice", "laptop", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := private.PublicKey().String()
	pending := wireGuardLoginForTest(t, s, &msg.Message{Type: msg.TypeLogin, WireGuardEnrollmentToken: invite, WireGuardPublicKey: pub})
	if !pending.WireGuardApprovalPending || pending.MCPURL != "" || pending.Error != "" {
		t.Fatalf("待审批设备未被正确隔离 %v", pending.Error)
	}
	if _, err := reg.SetApproval("laptop", true); err != nil {
		t.Fatal(err)
	}
	login := &msg.Message{Type: msg.TypeLogin, WireGuardDeviceToken: pending.WireGuardDeviceToken, WireGuardPublicKey: pub}
	approved := wireGuardLoginForTest(t, s, login)
	if approved.WireGuardApprovalPending || approved.MCPURL != cfg.MCPPublicURL || !approved.WireGuardOnly {
		t.Fatalf("审批后未收到 MCP 地址 %v", approved.Error)
	}
	c := &Control{server: s, info: login, mcpAllowed: true, mcpDeviceID: "laptop", wireguardOnly: true}
	if !c.canDiagnose() {
		t.Fatal("已批准设备不可用")
	}
	if _, err := reg.SetEnabled("laptop", false); err != nil {
		t.Fatal(err)
	}
	if c.canDiagnose() {
		t.Fatal("设备禁用后仍可诊断")
	}
	if err := c.handleMsg(&msg.Message{Type: msg.TypeMCPGrant, MCP: &msg.MCP{Grant: strings.Repeat("a", 64)}}); err == nil {
		t.Fatal("设备禁用后仍可授权")
	}
}
