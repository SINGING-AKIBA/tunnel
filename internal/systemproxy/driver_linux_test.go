package systemproxy

import (
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// 只在临时 D-Bus 会话与隔离的用户配置目录中写入代理设置。
func TestGNOMEPrivateSession(t *testing.T) {
	if os.Getenv("TUNNEL_TEST_PRIVATE_DBUS") != "1" {
		t.Skip("需要隔离的 D-Bus 会话")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Getenv("HOME") != "/tmp/desktop" {
		t.Fatal("需要专用测试容器")
	}
	d := desktop()
	if d == nil {
		t.Fatal("GNOME 桌面未就绪")
	}
	baseline, err := d.read("")
	if err != nil || d.active(baseline) {
		t.Fatal("初始状态异常", err)
	}
	path := filepath.Join(t.TempDir(), "test.proxy-backup")
	for _, item := range []struct{ mode, addr string }{{"auto", "127.0.0.1:11808"}, {"pac", "http://127.0.0.1:11808/proxy.pac"}} {
		undo, err := Apply(path, item.mode, item.addr, false)
		if err != nil {
			t.Fatal(err)
		}
		current, err := d.read("")
		if err != nil || !d.active(current) {
			t.Fatal("未启用", err)
		}
		if err = undo(); err != nil {
			t.Fatal(err)
		}
		restored, err := d.read("")
		if err != nil || !maps.Equal(restored, baseline) {
			t.Fatal("未恢复", err)
		}
	}
}

func TestGNOMEPlan(t *testing.T) {
	original := settings{"mode": "'auto'", "autoconfig-url": "'http://old/pac'", "http.host": "'remote'", "http.port": "8080", "http.use-authentication": "true", "https.host": "''", "https.port": "0", "ftp.host": "''", "socks.host": "'oldproxy'", "ignore-hosts": "['localhost']"}
	before := maps.Clone(original)
	d := gnome{}
	s, err := d.plan(before, "auto", "127.0.0.1:11809")
	if err != nil || !d.active(original) || s["mode"] != "'manual'" || s["http.port"] != "11809" || s["https.port"] != "11809" || s["http.host"] != "'127.0.0.1'" || s["http.use-authentication"] != "false" || s["socks.host"] != "''" || !maps.Equal(before, original) {
		t.Fatal(err, s)
	}
	s, err = d.plan(before, "pac", "http://127.0.0.1:11809/pac")
	if err != nil || s["mode"] != "'auto'" || s["http.host"] != original["http.host"] || s["autoconfig-url"] != "'http://127.0.0.1:11809/pac'" {
		t.Fatal(err, s)
	}
}
