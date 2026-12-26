package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnel/internal/config"
)

func testEgressConfig() config.ServerConfig {
	cfg := config.DefaultServerConfig()
	cfg.WireGuardInterface = "wg-tunnel-srv"
	cfg.WireGuardWANInterface = "eth0"
	cfg.WireGuardIPv4Pool = "10.240.1.0/24"
	cfg.WireGuardEnableNAT = true
	return cfg
}

func testEgressPolicy(t *testing.T) config.WireGuardEgressPolicy {
	t.Helper()
	p, err := makeEgressPolicy(testEgressConfig(), "8443,443,443", "27015", "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWireGuardEgressPolicyScope(t *testing.T) {
	p := testEgressPolicy(t)
	if p.TCP != "443,8443" || p.UDP != "27015" {
		t.Fatal(p)
	}
	for _, bad := range []string{"1:65535", "*", "0", "53", "65536", "443,", "443\n-j ACCEPT", "443; true", "+443"} {
		if _, err := normalizeEgressPorts(bad); err == nil {
			t.Errorf("接受了非法端口 %q", bad)
		}
	}
	for _, pool := range []string{"0.0.0.0/0", "192.168.0.0/8", "2001:db8::/64"} {
		cfg := config.ServerConfig{WireGuardEnableNAT: true, WireGuardInterface: "wg0", WireGuardWANInterface: "eth0", WireGuardIPv4Pool: pool}
		if _, err := makeEgressPolicy(cfg, "443", "", ""); err == nil {
			t.Errorf("接受了非法池 %q", pool)
		}
	}
	script := egressRestoreScript(p, firewallLayout{position: 2}, false)
	for _, want := range []string{
		"*filter\n-N TLSWG-",
		"-I DOCKER-USER 2 ",
		"-i wg-tunnel-srv -d 169.254.0.0/16",
		"-i wg-tunnel-srv -d 100.64.0.0/10",
		"-i wg-tunnel-srv -o eth0 -s 10.240.1.0/24 -p tcp --dport 443 -m conntrack --ctstate NEW,ESTABLISHED",
		"-i eth0 -o wg-tunnel-srv -d 10.240.1.0/24 -p udp --sport 27015 -m conntrack --ctstate ESTABLISHED",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("缺少 %q", want)
		}
	}
	for _, forbidden := range []string{"-P FORWARD", "-F DOCKER-USER", "-A INPUT", "--dport 53 ", "-D DOCKER-USER"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("意外更改 %q", forbidden)
		}
	}
	revoke := egressRestoreScript(p, firewallLayout{managed: true}, true)
	if !strings.Contains(revoke, "-D DOCKER-USER -m comment --comment tunnel-wg-egress-v1 -j "+egressChain(p)) ||
		!strings.Contains(revoke, "-X "+egressChain(p)) || strings.Contains(revoke, "-j ACCEPT") {
		t.Fatal(revoke)
	}
}

func TestWireGuardEgressDNSValidation(t *testing.T) {
	cfg := testEgressConfig()
	p, err := makeEgressPolicy(cfg, "", "27015", " 208.67.222.222, 9.9.9.9, 1.1.1.1,9.9.9.9 ")
	if err != nil || p.DNS != "1.1.1.1,9.9.9.9,208.67.222.222" {
		t.Fatalf("DNS 未正确规范化: %q %v", p.DNS, err)
	}
	if _, err := makeEgressPolicy(cfg, "", "", "1.1.1.1"); err == nil {
		t.Fatal("DNS 不应替代应用端口")
	}
	for _, bad := range []string{
		"0.0.0.1", "10.1.2.3", "100.100.100.200", "127.0.0.1", "169.254.169.254", "172.16.0.1",
		"192.0.0.8", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.51.100.1",
		"203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::ffff:8.8.8.8", "2001:db8::53",
		"8.8.8.8:53", "1.1.1.1/32", "dns.example", "8.8.8.8,", "8.8.8.8,10.0.0.1", "1.1.1.1,1.0.0.1,9.9.9.9,8.8.8.8,8.8.4.4",
		"8.8.8.8 -j ACCEPT", "8.8.8.8\n-A FORWARD -j ACCEPT", "8.8.8.8; true",
	} {
		if _, err := makeEgressPolicy(cfg, "443", "", bad); err == nil {
			t.Errorf("接受了非法 DNS %q", bad)
		}
		cfg.WireGuardEgress = p
		cfg.WireGuardEgress.DNS = bad
		if _, err := savedEgressPolicy(cfg); err == nil {
			t.Errorf("恢复策略接受了非法 DNS %q", bad)
		}
	}
}

func TestWireGuardEgressDNSScope(t *testing.T) {
	p := testEgressPolicy(t)
	original := egressRestoreScript(p, firewallLayout{position: 2}, false)
	p.DNS = "1.1.1.1,9.9.9.9"
	script := egressRestoreScript(p, firewallLayout{position: 2}, false)
	// 除了精确匹配的 DNS 规则，原有端口规则、默认策略和 Docker 链都应保持原样。
	for _, dns := range strings.Split(p.DNS, ",") {
		for _, proto := range []string{"udp", "tcp"} {
			for _, match := range []string{
				fmt.Sprintf("-i wg-tunnel-srv -o eth0 -s 10.240.1.0/24 -d %s/32 -p %s --dport 53 -m conntrack --ctstate NEW,ESTABLISHED", dns, proto),
				fmt.Sprintf("-i eth0 -o wg-tunnel-srv -s %s/32 -d 10.240.1.0/24 -p %s --sport 53 -m conntrack --ctstate ESTABLISHED", dns, proto),
			} {
				line := "-A " + egressChain(p) + " " + match + " -m comment --comment " + egressRuleTag + " -j ACCEPT\n"
				if strings.Count(script, line) != 1 {
					t.Fatalf("缺少精确的 DNS 规则 %q", line)
				}
				script = strings.Replace(script, line, "", 1)
			}
		}
	}
	if script != original {
		t.Fatal("DNS 放行意外修改了其他规则")
	}
}

func TestWireGuardEgressDNSConfirmationAndRollback(t *testing.T) {
	newStore := func(cfg config.ServerConfig) *config.Store[config.ServerConfig] {
		t.Helper()
		store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), func() config.ServerConfig { return cfg })
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	cfg := testEgressConfig()
	cfg.WireGuardEgress = testEgressPolicy(t)
	s := &Server{store: newStore(cfg)}
	managed := true
	var scripts []string
	fw := egressFirewall{
		read: func(context.Context, config.WireGuardEgressPolicy, bool) (string, firewallLayout, error) {
			return "isolated", firewallLayout{managed: managed, position: 1}, nil
		},
		apply: func(_ context.Context, script string) error {
			scripts = append(scripts, script)
			managed = !strings.Contains(script, "-X ")
			return nil
		},
	}
	post := func(req egressRequest, want int) egressPlan {
		t.Helper()
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/wireguard/egress-ports", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Tunnel-Firewall-Action", "1")
		w := httptest.NewRecorder()
		s.serveWireGuardEgress(w, r, fw)
		if w.Code != want {
			t.Fatalf("%s 返回 HTTP %d，期望 %d：%s", req.Action, w.Code, want, w.Body.String())
		}
		var result egressPlan
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}

	// 升级前没有 DNS 字段的策略仍能按原范围撤销。
	old := post(egressRequest{Action: "preview-revoke"}, http.StatusOK)
	post(egressRequest{Action: "revoke", Confirmation: old.Confirmation}, http.StatusOK)
	if managed || len(scripts) != 1 || s.store.Get().WireGuardEgress != (config.WireGuardEgressPolicy{}) {
		t.Fatal("未能撤销旧策略")
	}
	dns, other := "9.9.9.9, 1.1.1.1", "8.8.8.8"
	plan := post(egressRequest{Action: "preview", TCP: "443", DNS: &dns}, http.StatusOK)
	post(egressRequest{Action: "apply", TCP: "443", DNS: &other, Confirmation: plan.Confirmation}, http.StatusConflict)
	if plan.Policy.DNS != "1.1.1.1,9.9.9.9" || plan.Confirmation == "" || len(scripts) != 1 {
		t.Fatal("预览未绑定规范化后的 DNS，或错误应用了未确认的规则")
	}
	post(egressRequest{Action: "apply", TCP: "443", DNS: &dns, Confirmation: plan.Confirmation}, http.StatusOK)
	if err := s.store.Load(); err != nil {
		t.Fatal(err)
	}
	if saved, err := savedEgressPolicy(s.store.Get()); err != nil || saved != plan.Policy || !managed {
		t.Fatalf("DNS 策略未正确持久化: %+v %v", saved, err)
	}
	// 旧面板修改应用端口时不提供 dns，不能清空已保存的白名单。
	legacy := post(egressRequest{Action: "preview", UDP: "27015"}, http.StatusOK)
	post(egressRequest{Action: "apply", UDP: "27015", Confirmation: legacy.Confirmation}, http.StatusOK)
	before := s.store.Get()
	if legacy.Policy.DNS != plan.Policy.DNS || before.WireGuardEgress != legacy.Policy {
		t.Fatal("旧页面丢失了已确认的 DNS")
	}
	empty := ""
	clear := post(egressRequest{Action: "preview", UDP: "27015", DNS: &empty}, http.StatusOK)
	if clear.Policy.DNS != "" {
		t.Fatal("显式清空未反映在预览中")
	}
	// 将测试配置路径建为目录，模拟原子保存失败。回滚必须恢复全部旧 DNS 规则。
	goodStore := s.store
	s.store = newStore(before)
	if err := os.Mkdir(s.store.Path(), 0o700); err != nil {
		t.Fatal(err)
	}
	n := len(scripts)
	update := egressRequest{Action: "apply", UDP: "27015", DNS: &empty, Confirmation: clear.Confirmation}
	post(update, http.StatusInternalServerError)
	if len(scripts) != n+2 || strings.Contains(scripts[n], "--dport 53 ") ||
		scripts[n+1] != egressRestoreScript(legacy.Policy, firewallLayout{managed: true}, false) ||
		s.store.Get().WireGuardEgress != legacy.Policy || s.egress.lastApplied != legacy.Policy {
		t.Fatal("保存失败没有完整恢复旧 DNS 放行规则")
	}
	s.store = goodStore
	post(update, http.StatusOK)
	if s.store.Get().WireGuardEgress != clear.Policy || strings.Contains(scripts[len(scripts)-1], "--dport 53 ") {
		t.Fatal("没有按预览清空 DNS")
	}
}

func TestWireGuardEgressPlainForward(t *testing.T) {
	p := testEgressPolicy(t)
	chain := egressChain(p)
	base := "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
	layout, err := inspectEgressLayout(base, chain, false)
	if err != nil {
		t.Fatal(err)
	}
	jump := "FORWARD -m comment --comment " + egressRuleTag + " -j " + chain
	script := egressRestoreScript(p, layout, false)
	if !strings.Contains(script, "-A "+jump+"\n") || strings.Contains(script, "DOCKER-USER") ||
		strings.Contains(script, "-P FORWARD") || strings.Contains(script, "-F FORWARD") {
		t.Fatalf("未在默认丢弃的空转发链追加独立跳转：%s", script)
	}
	owned := "-N " + chain + "\n-A " + jump + "\n"
	layout, err = inspectEgressLayout(base+owned, chain, false)
	if err != nil || !layout.managed || strings.Contains(egressRestoreScript(p, layout, false), "-A FORWARD") {
		t.Fatalf("重启时不应重复添加规则：%+v %v", layout, err)
	}
	// Even if the host policy subsequently changes, revoke only the jump we own.
	changed := strings.Replace(base, "FORWARD DROP", "FORWARD ACCEPT", 1) + owned + "-A FORWARD -j DROP\n"
	layout, err = inspectEgressLayout(changed, chain, true)
	if err != nil || !strings.Contains(egressRestoreScript(p, layout, true), "-D "+jump+"\n") {
		t.Fatalf("无法撤销托管规则：%+v %v", layout, err)
	}
	for _, unsafe := range []string{
		changed, base + "-A FORWARD -j DROP\n", base + "-N DOCKER-USER\n",
		base + "-A FORWARD -s 10.0.0.0/8 -j ACCEPT\n", base + owned + "-A FORWARD -j RETURN\n",
		base + strings.Replace(owned, "-A FORWARD ", "-A FORWARD -i eth0 ", 1),
		base + owned + "-N DOCKER-USER\n-A FORWARD -j DOCKER-USER\n",
	} {
		if _, err := inspectEgressLayout(unsafe, chain, false); err == nil {
			t.Errorf("不应接管现有转发策略：%q", unsafe)
		}
	}
}

func TestWireGuardEgressPreservesDockerRules(t *testing.T) {
	p := testEgressPolicy(t)
	chain := egressChain(p)
	base := "-P FORWARD DROP\n-N DOCKER-USER\n-A FORWARD -j DOCKER-USER\n-A DOCKER-USER -s 10.240.1.99/32 -j DROP\n-A DOCKER-USER -j RETURN\n"
	layout, err := inspectEgressLayout(base, chain, false)
	if err != nil || layout.managed || layout.position != 2 {
		t.Fatalf("%+v %v", layout, err)
	}
	owned := "-N " + chain + "\n-A DOCKER-USER -m comment --comment \"" + egressRuleTag + "\" -j " + chain + "\n"
	withOwned := strings.Replace(base, "-A DOCKER-USER -j RETURN", strings.TrimSpace(owned)+"\n-A DOCKER-USER -j RETURN", 1)
	layout, err = inspectEgressLayout(withOwned, chain, false)
	if err != nil || !layout.managed {
		t.Fatalf("%+v %v", layout, err)
	}
	for _, unsafe := range []string{
		strings.Replace(base, "-P FORWARD DROP", "-P FORWARD ACCEPT", 1),
		strings.Replace(base, "-j RETURN", "-j DROP", 1),
		base + "-N " + chain + "\n",
		withOwned + "-A FORWARD -j " + chain + "\n",
		withOwned + "-A " + chain + " -j ACCEPT\n",
		base + "-A DOCKER-USER -p tcp -j DROP\n",
	} {
		if _, err := inspectEgressLayout(unsafe, chain, false); err == nil {
			t.Errorf("未拒绝不安全拓扑：%q", unsafe)
		}
	}
}

func TestWireGuardEgressDashboardRejectsUnauthorizedRequests(t *testing.T) {
	d, _ := newDashTest(t, config.DefaultServerConfig())
	d.sessions["egress"] = timeNowAddHour()
	for _, tc := range []struct {
		method, body    string
		session, header bool
		want            int
	}{
		{http.MethodGet, "", false, false, http.StatusUnauthorized},
		{http.MethodPost, `{"action":"apply"}`, true, false, http.StatusForbidden},
		{http.MethodPost, `{"action":"preview","tcp":"1:65535"}`, true, true, http.StatusBadRequest},
		{http.MethodPost, `{"action":"preview","tcp":"443","wan":"eth99"}`, true, true, http.StatusBadRequest},
		{http.MethodOptions, "", true, true, http.StatusMethodNotAllowed},
		{http.MethodGet, "", true, false, http.StatusOK},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, "/api/wireguard/egress-ports", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		if tc.session {
			r.AddCookie(&http.Cookie{Name: "tunnel_srv_sess", Value: "egress"})
		}
		if tc.header {
			r.Header.Set("X-Tunnel-Firewall-Action", "1")
		}
		d.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: got %d want %d (%s)", tc.method, w.Code, tc.want, w.Body.String())
		}
	}
}
