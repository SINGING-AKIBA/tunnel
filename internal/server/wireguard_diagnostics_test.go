package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tunnel/internal/config"
)

func TestWireGuardDiagnosticsInspectsRuntime(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.WireGuardInterface = "wg-tunnel-srv"
	cfg.WireGuardWANInterface = "eth0"
	cfg.WireGuardIPv4Pool = "10.240.1.0/24"
	cfg.WireGuardListenPort = 51820
	cfg.WireGuardEnableNAT = true

	probe := wireGuardDiagnosticProbe{
		platform: "linux",
		readFile: func(path string) ([]byte, error) {
			if path != "/proc/sys/net/ipv4/ip_forward" {
				t.Fatalf("意外文件读取：%s", path)
			}
			return []byte("1\n"), nil
		},
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch name + " " + strings.Join(args, " ") {
			case "ip -j link show dev wg-tunnel-srv":
				return []byte(`[{"ifname":"wg-tunnel-srv","flags":["UP"]}]`), nil
			case "ip -j link show dev eth0":
				return []byte(`[{"ifname":"eth0","flags":["UP"]}]`), nil
			case "ss -H -lun sport = :51820":
				return []byte("UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*"), nil
			case "ip -j -4 route get 1.1.1.1 from 10.240.1.1 iif wg-tunnel-srv":
				return []byte(`[{"dev":"eth0"}]`), nil
			case "nft list table inet tunnel_wg_nat":
				return []byte(`table inet tunnel_wg_nat {
					chain postrouting {
						oifname "eth0" ip saddr 10.240.1.0/24 counter packets 95 bytes 11210 masquerade
					}
				}`), nil
			case "nft -j list ruleset":
				return []byte(`{"nftables":[{"chain":{"family":"ip","name":"FORWARD","hook":"forward","policy":"drop"}}]}`), nil
			case "iptables -S":
				return nil, errors.New("未安装")
			default:
				t.Fatalf("意外的命令：%s %v", name, args)
				return nil, nil
			}
		},
	}
	assertWireGuardDiagnosticStates(t, inspectWireGuardHost(context.Background(), cfg, probe), map[string]string{
		"wireguard_interface": "ok", "wan_interface": "ok", "udp_listener": "ok", "ipv4_forwarding": "ok",
		"egress_route": "ok", "tunnel_nat": "ok", "forward_firewall": "warning", "client_end_to_end": "unknown",
	})

	original := probe.run
	probe.run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch name + " " + strings.Join(args, " ") {
		case "ss -H -lun sport = :51820":
			return nil, nil
		case "ip -j -4 route get 1.1.1.1 from 10.240.1.1 iif wg-tunnel-srv":
			return []byte(`[{"dev":"eth1"}]`), nil
		case "nft list table inet tunnel_wg_nat":
			return []byte(`oifname "eth1" ip saddr 10.240.1.0/24 masquerade`), nil
		case "nft -j list ruleset":
			return nil, errors.New("无权限")
		case "iptables -S":
			return []byte("-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n"), nil
		default:
			return original(ctx, name, args...)
		}
	}
	probe.readFile = func(string) ([]byte, error) { return []byte("0\n"), nil }
	assertWireGuardDiagnosticStates(t, inspectWireGuardHost(context.Background(), cfg, probe), map[string]string{
		"udp_listener": "warning", "ipv4_forwarding": "warning", "egress_route": "warning", "tunnel_nat": "warning",
		"forward_firewall": "warning", "client_end_to_end": "unknown",
	})

	probe.run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("权限不足") }
	probe.readFile = func(string) ([]byte, error) { return nil, errors.New("权限不足") }
	assertWireGuardDiagnosticStates(t, inspectWireGuardHost(context.Background(), cfg, probe), map[string]string{
		"wireguard_interface": "unknown", "udp_listener": "unknown", "ipv4_forwarding": "unknown",
		"egress_route": "unknown", "tunnel_nat": "unknown", "forward_firewall": "unknown",
	})
}

func TestForwardFirewallDiagnosticTracksManagedEgress(t *testing.T) {
	cfg := testEgressConfig()
	base := "-P FORWARD DROP\n"
	check := func(rules, state, fragment string) {
		t.Helper()
		got, message := forwardFirewallDiagnostic(cfg, rules)
		if state != got || !strings.Contains(message, fragment) {
			t.Errorf("got %s %q, want %s %q", got, message, state, fragment)
		}
	}
	check("", "warning", "nftables")
	check(base, "warning", "核对预填")
	cfg.WireGuardEgress = testEgressPolicy(t)
	cfg.WireGuardEgress.Standalone = true
	chain := egressChain(cfg.WireGuardEgress)
	rules := base + "-N " + chain + "\n-A FORWARD -m comment --comment " + egressRuleTag + " -j " + chain
	check(rules, "warning", "缺少 DNS。")
	cfg.WireGuardEgress.TCP = "10002"
	check(rules, "warning", "缺少 TCP 443 和 DNS。")
	cfg.WireGuardEgress.DNS = "1.1.1.1"
	check(rules, "warning", "缺少 TCP 443。")
	cfg.WireGuardEgress.TCP = "443,10002"
	check(rules, "unknown", "已找到 Tunnel 转发链")
	cfg.WireGuardEgress.Standalone = false
	check(rules, "warning", "未确认")
	cfg.WireGuardEgress.Standalone = true
	check(base, "warning", "未确认")
	cfg.WireGuardWANInterface = "eth1"
	check(rules, "warning", "未确认")
}

func assertWireGuardDiagnosticStates(t *testing.T, report wireGuardDiagnostics, want map[string]string) {
	t.Helper()
	got := make(map[string]string)
	for _, check := range report.Checks {
		got[check.ID] = check.State
	}
	for id, state := range want {
		if got[id] != state {
			t.Errorf("%s: got %q, want %q", id, got[id], state)
		}
	}
}

func TestWireGuardDiagnosticsDashboardAuthAndGET(t *testing.T) {
	d, _ := newDashTest(t, config.DefaultServerConfig())
	d.sessions["diag"] = timeNowAddHour()
	perform := func(method string, signedIn bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/wireguard/diagnostics", nil)
		if signedIn {
			req.AddCookie(&http.Cookie{Name: "tunnel_srv_sess", Value: "diag"})
		}
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, req)
		return w
	}
	if w := perform(http.MethodGet, false); w.Code != http.StatusUnauthorized {
		t.Fatalf("匿名请求状态：%d", w.Code)
	}
	if w := perform(http.MethodPost, true); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("非 GET 请求：%d", w.Code)
	}
	w := perform(http.MethodGet, true)
	var report wireGuardDiagnostics
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &report) != nil || report.CheckedAt.IsZero() {
		t.Fatalf("诊断返回无效：%d %s", w.Code, w.Body.String())
	}
	assertWireGuardDiagnosticStates(t, report, map[string]string{"configuration": "skipped"})
}
