package client

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"

	"testing"
	"tunnel/internal/msg"

	"tunnel/internal/config"
)

func TestBuildFTPProxies(t *testing.T) {
	proxies, err := buildFTPProxies("ftp", "127.0.0.1", 21, 50000, 50003, true)
	if err != nil {
		t.Fatalf("生成 FTP 映射失败: %v", err)
	}
	if len(proxies) != 5 {
		t.Fatalf("期望 1 条控制连接和 4 条被动端口映射，得到 %d", len(proxies))
	}
	control := proxies[0]
	if control.AppProtocol != "ftp-control" || control.LocalPort != 21 || control.RemotePort != 21 {
		t.Fatalf("FTP 控制连接配置错误: %+v", control)
	}
	if control.PassivePortStart != 50000 || control.PassivePortEnd != 50003 {
		t.Fatalf("FTP 被动端口范围未保存: %+v", control)
	}
	for i, proxy := range proxies[1:] {
		wantPort := 50000 + i
		if proxy.AppProtocol != "ftp-passive" || proxy.Group != "ftp" || proxy.LocalPort != wantPort || proxy.RemotePort != wantPort {
			t.Fatalf("被动端口映射错误: %+v", proxy)
		}
	}
}

func TestBuildFTPProxiesRejectsUnsafeRanges(t *testing.T) {
	tests := []struct {
		name                string
		control, start, end int
	}{
		{name: "empty range", control: 21, start: 0, end: 0},
		{name: "privileged passive port", control: 21, start: 20, end: 30},
		{name: "reversed range", control: 21, start: 50100, end: 50000},
		{name: "control overlaps passive", control: 50001, start: 50000, end: 50002},
		{name: "too many ports", control: 21, start: 50000, end: 50128},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := buildFTPProxies("ftp", "", tt.control, tt.start, tt.end, true); err == nil {
				t.Fatal("非法 FTP 端口范围必须拒绝")
			}
		})
	}
}

func TestFTPProxySaveEndpointCreatesAndDeletesGroup(t *testing.T) {
	store, err := config.NewStore(filepath.Join(t.TempDir(), "client.json"), config.DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	cli := New(store)
	dashboard := NewDashboard(cli)

	body := map[string]any{
		"name": "ftp", "localIp": "127.0.0.1", "controlPort": 21,
		"passivePortStart": 50000, "passivePortEnd": 50002, "enabled": true,
	}
	payload, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/proxy/save-ftp?mode=add", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	dashboard.handleFTPProxySave(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存 FTP 隧道组失败: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := len(store.Get().Proxies); got != 4 {
		t.Fatalf("期望控制端口 + 3 个被动端口，共 4 条配置；得到 %d", got)
	}

	delReq := httptest.NewRequest(http.MethodPost, "/api/proxy/delete?name=ftp", nil)
	delRec := httptest.NewRecorder()
	dashboard.handleProxyDelete(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("删除 FTP 隧道组失败: status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	if got := len(store.Get().Proxies); got != 0 {
		t.Fatalf("删除 FTP 组后仍有 %d 条子隧道", got)
	}
}

func TestFTPProxySaveEndpointRejectsOversizedRange(t *testing.T) {
	store, err := config.NewStore(filepath.Join(t.TempDir(), "client.json"), config.DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	dashboard := NewDashboard(New(store))
	body := map[string]any{
		"name": "ftp", "controlPort": 21,
		"passivePortStart": 50000, "passivePortEnd": 50200, "enabled": true,
	}
	payload, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/proxy/save-ftp?mode=add", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	dashboard.handleFTPProxySave(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("超大 FTP 端口范围应返回 400，得到 %d", rec.Code)
	}
	if len(store.Get().Proxies) != 0 {
		t.Fatal("非法 FTP 配置不能写入 Store")
	}
}

func TestValidateFTPProxyReplacementProtectsOtherTunnels(t *testing.T) {
	next, err := buildFTPProxies("ftp", "127.0.0.1", 21, 50000, 50001, true)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		existing []*msg.ProxyConf
		mode     string
		wantErr  bool
	}{
		{
			name: "add existing FTP group",
			existing: []*msg.ProxyConf{
				{Name: "ftp", Group: "ftp", AppProtocol: "ftp-control", Type: "tcp", RemotePort: 21},
			},
			mode: "add", wantErr: true,
		},
		{
			name: "edit existing FTP group",
			existing: []*msg.ProxyConf{
				{Name: "ftp", Group: "ftp", AppProtocol: "ftp-control", Type: "tcp", RemotePort: 21},
				{Name: "ftp-pasv-50000", Group: "ftp", AppProtocol: "ftp-passive", Type: "tcp", RemotePort: 50000},
			},
			mode: "edit", wantErr: false,
		},
		{
			name: "edit cannot replace ordinary tunnel",
			existing: []*msg.ProxyConf{
				{Name: "ftp", Type: "tcp", RemotePort: 21},
			},
			mode: "edit", wantErr: true,
		},
		{
			name: "passive tunnel name collision",
			existing: []*msg.ProxyConf{
				{Name: "ftp-pasv-50000", Type: "tcp", RemotePort: 40000},
			},
			mode: "add", wantErr: true,
		},
		{
			name: "TCP remote port collision",
			existing: []*msg.ProxyConf{
				{Name: "other", Type: "tcp", RemotePort: 50000},
			},
			mode: "add", wantErr: true,
		},
		{
			name: "UDP can share numeric port with TCP",
			existing: []*msg.ProxyConf{
				{Name: "dns", Type: "udp", RemotePort: 50000},
			},
			mode: "add", wantErr: false,
		},
		{name: "edit missing group", mode: "edit", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateFTPProxyReplacement(tt.existing, next, "ftp", tt.mode)
			if (err != nil) != tt.wantErr {
				t.Fatalf("校验结果错误: err=%v wantErr=%v", err, tt.wantErr)
			}
		})
	}
}

func TestFTPProxySaveEndpointRejectsUnknownMode(t *testing.T) {
	store, err := config.NewStore(filepath.Join(t.TempDir(), "client.json"), config.DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	dashboard := NewDashboard(New(store))
	body := map[string]any{
		"name": "ftp", "controlPort": 21,
		"passivePortStart": 50000, "passivePortEnd": 50001, "enabled": true,
	}
	payload, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/proxy/save-ftp?mode=replace", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	dashboard.handleFTPProxySave(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("未知模式应返回 400，得到 %d", rec.Code)
	}
	if len(store.Get().Proxies) != 0 {
		t.Fatal("未知模式不能修改配置")
	}
}
