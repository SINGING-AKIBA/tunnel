package msg

import "testing"

func TestProxyTemplatesHaveUniqueValidDefaults(t *testing.T) {
	templates := ProxyTemplates()
	expected := map[string]struct {
		transport string
		port      int
	}{
		"ssh":               {"tcp", 22},
		"ftp-control":       {"tcp", 21},
		"mysql":             {"tcp", 3306},
		"postgresql":        {"tcp", 5432},
		"redis":             {"tcp", 6379},
		"mongodb":           {"tcp", 27017},
		"rdp":               {"tcp", 3389},
		"vnc":               {"tcp", 5900},
		"smtp-relay":        {"tcp", 25},
		"smtp":              {"tcp", 587},
		"imap":              {"tcp", 143},
		"imaps":             {"tcp", 993},
		"mqtt":              {"tcp", 1883},
		"mqtt-tls":          {"tcp", 8883},
		"minecraft-java":    {"tcp", 25565},
		"vless-reality-tcp": {"tcp", 443},
		"vmess-tcp":         {"tcp", 10086},
		"trojan-tcp":        {"tcp", 443},
		"shadowsocks-tcp":   {"tcp", 8388},
		"socks5-tcp":        {"tcp", 1080},
		"http-proxy-tcp":    {"tcp", 8080},
		"dns-udp":           {"udp", 53},
		"ntp":               {"udp", 123},
		"syslog-udp":        {"udp", 514},
		"wireguard":         {"udp", 51820},
	}
	if len(templates) != len(expected) {
		t.Fatalf("模板数量错误: got=%d want=%d", len(templates), len(expected))
	}
	seen := make(map[string]bool, len(templates))
	for _, template := range templates {
		if template.ID == "" || template.Name == "" || template.Description == "" {
			t.Fatalf("模板标识、名称和说明不能为空: %+v", template)
		}
		if seen[template.ID] {
			t.Fatalf("模板标识重复: %s", template.ID)
		}
		seen[template.ID] = true
		want, ok := expected[template.ID]
		if !ok {
			t.Fatalf("出现未定义的模板: %s", template.ID)
		}
		if template.Type != want.transport || template.Port != want.port {
			t.Fatalf("模板 %s 默认值错误: got=%s/%d want=%s/%d",
				template.ID, template.Type, template.Port, want.transport, want.port)
		}
	}
	for id := range expected {
		if !seen[id] {
			t.Errorf("缺少模板: %s", id)
		}
	}
}
