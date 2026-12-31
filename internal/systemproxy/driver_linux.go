package systemproxy

import (
	"fmt"
	"maps"
	"net"
	"os"
	"strings"
)

type gnome struct{}

func desktop() driver {
	if !strings.Contains(strings.ToUpper(os.Getenv("XDG_CURRENT_DESKTOP")), "GNOME") || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return nil
	}
	for _, path := range []string{"/usr/bin/gsettings", "/usr/bin/dconf"} {
		if _, err := os.Stat(path); err != nil {
			return nil
		}
	}
	return gnome{}
}

var gnomeKeys = []string{"mode", "autoconfig-url", "ignore-hosts", "http.host", "http.port", "http.use-authentication", "https.host", "https.port", "socks.host", "ftp.host"}

func (gnome) read(string) (settings, error) {
	// 仅按固定字段读取，避免读取和保存用户名、密码。
	s := settings{}
	for _, key := range gnomeKeys {
		schema, field := "org.gnome.system.proxy", key
		if group, k, ok := strings.Cut(key, "."); ok {
			schema += "." + group
			field = k
		}
		v, err := run("", "/usr/bin/gsettings", "get", schema, field)
		if err != nil || v == "" {
			return nil, errSettings
		}
		s[key] = v
	}
	return s, nil
}

func (gnome) active(s settings) bool { return s["mode"] != "'none'" }

func (gnome) plan(before settings, mode, target string) (settings, error) {
	if len(before) != len(gnomeKeys) {
		return nil, errSnapshot
	}
	for _, key := range gnomeKeys {
		if before[key] == "" || strings.ContainsAny(before[key], "\r\n\x00") {
			return nil, errSnapshot
		}
	}
	s := maps.Clone(before)
	if mode == "pac" {
		if strings.ContainsAny(target, "'\\") {
			return nil, errSettings
		}
		s["mode"] = "'auto'"
		s["autoconfig-url"] = "'" + target + "'"
		return s, nil
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, errSettings
	}
	s["mode"] = "'manual'"
	s["ignore-hosts"] = "['localhost', '127.0.0.0/8', '::1']"
	s["http.host"], s["https.host"] = "'"+host+"'", "'"+host+"'"
	s["http.port"], s["https.port"] = port, port
	s["http.use-authentication"] = "false"
	s["socks.host"], s["ftp.host"] = "''", "''"
	return s, nil
}

func (gnome) write(from, to settings) error {
	// dconf load 一次提交全部差异；任一键不可写则整批取消。
	var buf strings.Builder
	group := ""
	for _, key := range gnomeKeys {
		if from[key] == to[key] {
			continue
		}
		g, k, ok := strings.Cut(key, ".")
		if !ok {
			g, k = "/", key
		}
		if g != group {
			fmt.Fprintf(&buf, "[%s]\n", g)
			group = g
		}
		fmt.Fprintf(&buf, "%s=%s\n", k, to[key])
	}
	if buf.Len() == 0 {
		return nil
	}
	_, err := run(buf.String(), "/usr/bin/dconf", "load", "/system/proxy/")
	return err
}
