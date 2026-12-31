package systemproxy

import (
	_ "embed"
	"encoding/json"
	"maps"
	"net"
	"regexp"
	"strings"
)

type mac struct{}

func desktop() driver { return mac{} }

// 仅管理连接时的主网络服务。断开时即使更换了 Wi-Fi 或出口，也按原服务 ID 恢复。
var serviceID = regexp.MustCompile(`^[A-Fa-f0-9]{8}(-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}$`)

//go:embed preferences.js
var preferences string

func macPreferences(scope string, from, to settings) (settings, error) {
	if !serviceID.MatchString(scope) {
		return nil, errSettings
	}
	input, err := json.Marshal(struct {
		Scope    string
		From, To settings
	}{scope, from, to})
	if err != nil {
		return nil, errSettings
	}
	out, err := run(string(input), "/usr/bin/osascript", "-l", "JavaScript", "-e", preferences)
	if err != nil {
		return nil, errSettings
	}
	var values settings
	if json.Unmarshal([]byte(out), &values) != nil || values["scope"] != scope {
		return nil, errSettings
	}
	return values, nil
}

func (mac) read(scope string) (settings, error) {
	if scope == "" {
		state, err := run("show State:/Network/Global/IPv4\n", "/usr/sbin/scutil")
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(state, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if ok && strings.TrimSpace(k) == "PrimaryService" {
				scope = strings.TrimSpace(v)
				break
			}
		}
	}
	return macPreferences(scope, nil, nil)
}

func (mac) active(s settings) bool {
	for k, v := range s {
		if strings.HasSuffix(k, "Enable") && v != "0" && v != "false" {
			return true
		}
	}
	return false
}
func (mac) plan(before settings, mode, target string) (settings, error) {
	if !serviceID.MatchString(before["scope"]) {
		return nil, errSnapshot
	}
	s := maps.Clone(before)
	s["HTTPEnable"], s["HTTPSEnable"], s["SOCKSEnable"] = "0", "0", "0"
	s["ProxyAutoConfigEnable"], s["ProxyAutoDiscoveryEnable"] = "0", "0"
	if mode == "pac" {
		b, err := json.Marshal(target)
		if err != nil {
			return nil, errSettings
		}
		s["ProxyAutoConfigEnable"] = "1"
		s["ProxyAutoConfigURLString"] = string(b)
	} else {
		_, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, errSettings
		}
		for _, k := range []string{"HTTP", "HTTPS"} {
			s[k+"Enable"] = "1"
			s[k+"Proxy"] = `"127.0.0.1"`
			s[k+"Port"] = port
		}
		s["ExceptionsList"] = `["localhost","127.0.0.1","::1"]`
	}
	return s, nil
}

func (mac) write(from, to settings) error {
	_, err := macPreferences(from["scope"], from, to)
	return err
}
