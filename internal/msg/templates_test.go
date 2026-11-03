package msg

import "testing"

func TestProxyTemplatesHaveUniqueValidDefaults(t *testing.T) {
	templates := ProxyTemplates()
	if len(templates) < 15 {
		t.Fatalf("协议模板数量不足: %d", len(templates))
	}
	seen := make(map[string]bool, len(templates))
	for _, template := range templates {
		if template.ID == "" || template.Name == "" {
			t.Fatalf("模板标识和名称不能为空: %+v", template)
		}
		if seen[template.ID] {
			t.Fatalf("模板标识重复: %s", template.ID)
		}
		seen[template.ID] = true
		if template.Type != "tcp" && template.Type != "udp" {
			t.Fatalf("模板 %s 使用了未知传输类型 %q", template.ID, template.Type)
		}
		if template.Port < 1 || template.Port > 65535 {
			t.Fatalf("模板 %s 默认端口非法: %d", template.ID, template.Port)
		}
		if template.Description == "" {
			t.Fatalf("模板 %s 缺少支持边界说明", template.ID)
		}
	}
	if !seen["ssh"] || !seen["ftp-control"] || !seen["wireguard"] || !seen["dns-udp"] {
		t.Fatal("SSH、FTP 控制连接、DNS UDP 和 WireGuard 模板必须存在")
	}
}
