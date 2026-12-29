//go:build linux

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
)

func TestWireGuardEgressIPSetPermissionPreview(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	// 复现带 ipset 匹配规则时的错误。只模拟系统命令，不读取宿主防火墙。
	const tool = `#!/bin/sh
echo 'private-rule-details' >&2
echo "iptables v1.8.5 (nf_tables): Can't open socket to ipset." >&2
exit 1
`
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(tool), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := testEgressConfig()
	cfg.WireGuardEgress = testEgressPolicy(t)
	store, err := config.NewStore(filepath.Join(dir, "server.json"), func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: store}
	req := httptest.NewRequest(http.MethodPost, "/api/wireguard/egress-ports", strings.NewReader(`{"action":"preview-revoke"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tunnel-Firewall-Action", "1")
	w := httptest.NewRecorder()
	s.handleWireGuardEgress(w, req)
	body := w.Body.String()
	if w.Code != http.StatusConflict || !strings.Contains(body, "ipset") || !strings.Contains(body, "CAP_NET_RAW") ||
		strings.Contains(body, "private-rule-details") || store.Get().WireGuardEgress != cfg.WireGuardEgress {
		t.Fatalf("预览没有安全说明 ipset 权限问题：%d %s", w.Code, body)
	}
	report := s.wireGuardDiagnostics()
	assertWireGuardDiagnosticStates(t, report, map[string]string{"egress_iptables": "warning"})
	for _, check := range report.Checks {
		if check.ID == "egress_iptables" && (!strings.Contains(check.Message, "CAP_NET_RAW") || strings.Contains(check.Message, "private-rule-details")) {
			t.Fatalf("自检没有安全说明 ipset 权限问题：%s", check.Message)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "iptables-restore"), []byte(tool), 0755); err != nil {
		t.Fatal(err)
	}
	err = applyEgressScript(context.Background(), "*filter\nCOMMIT\n")
	if err == nil || !strings.Contains(err.Error(), "校验 iptables-restore") || !strings.Contains(err.Error(), "CAP_NET_RAW") || strings.Contains(err.Error(), "private-rule-details") {
		t.Fatalf("校验没有安全说明 ipset 权限问题：%v", err)
	}
}

// 仅在独立网络命名空间验证真实规则，永不修改测试宿主的防火墙。
func TestWireGuardEgressLinuxNamespace(t *testing.T) {
	if os.Getenv("TUNNEL_FIREWALL_NETNS_TEST") != "1" {
		t.Skip("设置 TUNNEL_FIREWALL_NETNS_TEST=1 后在有权限的隔离 Linux 中运行")
	}
	parent := os.Getenv("TUNNEL_EGRESS_PARENT_NETNS")
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 25*time.Second)
	defer stop()
	if parent == "" {
		bin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, "unshare", "--net", "--", bin, "-test.run=^TestWireGuardEgressLinuxNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "TUNNEL_EGRESS_PARENT_NETNS="+self)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("隔离验证失败: %v\n%s", err, out)
		}
		t.Log(string(out))
		return
	}
	if parent == self {
		t.Fatal("没有进入独立网络命名空间，已取消")
	}

	iptables := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "iptables", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("iptables %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	iptables("-P", "FORWARD", "DROP")
	plain := iptables("-S")
	p := testEgressPolicy(t)
	p.DNS = "1.0.0.1,1.1.1.1"
	// Exercise the actual startup and shutdown logic inside the new namespace.
	for _, name := range []string{p.WireGuard, p.WAN} {
		for _, args := range [][]string{{"link", "add", name, "type", "dummy"}, {"link", "set", name, "up"}} {
			if out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
				t.Fatalf("ip %v: %v\n%s", args, err, out)
			}
		}
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	restore := func(standalone bool) {
		t.Helper()
		cfg := testEgressConfig()
		cfg.WireGuardEgress = p
		cfg.WireGuardEgress.Standalone = standalone
		store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), func() config.ServerConfig { return cfg })
		if err != nil {
			t.Fatal(err)
		}
		s := &Server{store: store}
		old := iptables("-S")
		s.reconcileWireGuardEgress(false)
		got := iptables("-S")
		currentStandalone := !strings.Contains(old, "-N DOCKER-USER")
		if standalone != currentStandalone {
			if old != got {
				t.Fatal("防火墙结构变化后不应自动迁移授权")
			}
			return
		}
		if s.egress.lastApplied != cfg.WireGuardEgress || !strings.Contains(got, "--dport 443") ||
			strings.Count(got, "--dport 53 ") != 4 {
			t.Fatalf("服务启动没有恢复指定端口和 DNS：\n%s", got)
		}
		s.reconcileWireGuardEgress(true)
		if iptables("-S") != old {
			t.Fatal("服务关闭后未还原原有防火墙")
		}
	}
	restore(false)
	restore(true)
	update := func(remove bool) {
		t.Helper()
		layout, err := inspectEgressLayout(iptables("-S"), egressChain(p), remove)
		if err != nil {
			t.Fatal(err)
		}
		if err = applyEgressScript(ctx, egressRestoreScript(p, layout, remove)); err != nil {
			t.Fatal(err)
		}
	}
	update(false)
	update(false)
	if got := iptables("-S"); strings.Count(got, "-A FORWARD ") != 1 || !strings.Contains(got, "-P FORWARD DROP") ||
		!strings.Contains(got, "--dport 443") || strings.Count(got, "--dport 53 ") != 4 {
		t.Fatalf("独立主机的放行规则不正确：\n%s", got)
	}
	update(true)
	if got := iptables("-S"); got != plain {
		t.Fatalf("撤销后未还原独立主机防火墙：\n%s", got)
	}
	iptables("-N", "DOCKER-USER")
	iptables("-A", "FORWARD", "-j", "DOCKER-USER")
	iptables("-A", "DOCKER-USER", "-s", "10.240.1.99/32", "-j", "DROP")
	iptables("-A", "DOCKER-USER", "-j", "RETURN")
	baseline := iptables("-S")
	restore(true)
	restore(false)
	update(false)
	chains := iptables("-S")
	if !strings.Contains(chains, "--dport 443") || !strings.Contains(chains, "--dport 27015") ||
		!strings.Contains(chains, "-P FORWARD DROP") || !strings.Contains(chains, "-s 10.240.1.99/32 -j DROP") {
		t.Fatalf("规则未按预期安装:\n%s", chains)
	}
	p.TCP = "9443"
	update(false)
	chains = iptables("-S")
	if strings.Contains(chains, "--dport 443 ") || !strings.Contains(chains, "--dport 9443") {
		t.Fatalf("规则未按预期替换:\n%s", chains)
	}
	update(true)
	if got := iptables("-S"); got != baseline {
		t.Fatalf("撤销后外部规则发生变化:\n%s", got)
	}
}
