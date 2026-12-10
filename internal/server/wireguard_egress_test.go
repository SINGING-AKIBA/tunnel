package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tunnel/internal/config"
)

func testEgressPolicy(t *testing.T) config.WireGuardEgressPolicy {
	t.Helper()
	cfg := config.DefaultServerConfig()
	cfg.WireGuardInterface = "wg-tunnel-srv"
	cfg.WireGuardWANInterface = "eth0"
	cfg.WireGuardIPv4Pool = "10.240.1.0/24"
	cfg.WireGuardEnableNAT = true
	p, err := makeEgressPolicy(cfg, "8443,443,443", "27015")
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
		if _, err := makeEgressPolicy(cfg, "443", ""); err == nil {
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
