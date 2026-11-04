package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"tunnel/internal/msg"
)

func TestProxyTemplatesEndpointReturnsCatalog(t *testing.T) {
	dashboard := NewDashboard(newClientForLifecycleTest(t))
	req := httptest.NewRequest(http.MethodGet, "/api/proxy/templates", nil)
	rec := httptest.NewRecorder()
	dashboard.handleProxyTemplates(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("协议模板 API 应返回 200，得到 %d", rec.Code)
	}
	var response struct {
		Templates []msg.ProxyTemplate `json:"templates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("解析协议模板响应失败: %v", err)
	}
	if len(response.Templates) < 19 {
		t.Fatalf("协议模板目录不完整: got=%d want>=19", len(response.Templates))
	}
	byID := make(map[string]msg.ProxyTemplate, len(response.Templates))
	for _, template := range response.Templates {
		byID[template.ID] = template
	}
	for id, want := range map[string]struct {
		transport string
		port      int
	}{
		"ssh":            {"tcp", 22},
		"ftp-control":    {"tcp", 21},
		"mysql":          {"tcp", 3306},
		"postgresql":     {"tcp", 5432},
		"redis":          {"tcp", 6379},
		"mongodb":        {"tcp", 27017},
		"rdp":            {"tcp", 3389},
		"vnc":            {"tcp", 5900},
		"smtp-relay":     {"tcp", 25},
		"smtp":           {"tcp", 587},
		"imap":           {"tcp", 143},
		"imaps":          {"tcp", 993},
		"mqtt":           {"tcp", 1883},
		"mqtt-tls":       {"tcp", 8883},
		"minecraft-java": {"tcp", 25565},
		"dns-udp":        {"udp", 53},
		"ntp":            {"udp", 123},
		"syslog-udp":     {"udp", 514},
		"wireguard":      {"udp", 51820},
	} {
		got, ok := byID[id]
		if !ok || got.Type != want.transport || got.Port != want.port {
			t.Errorf("模板 %s 不存在或默认值错误: got=%+v", id, got)
		}
	}
}
