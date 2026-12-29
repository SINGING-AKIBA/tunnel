package server

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/time/rate"
	"tunnel/internal/config"
	"tunnel/internal/diagnostics"
	"tunnel/internal/msg"
)

func TestMCPRequestLimitDoesNotChargeEveryDevice(t *testing.T) {
	var grants []*publicGrant
	for i := range 32 {
		grants = append(grants, &publicGrant{name: strings.Repeat("a", i+1), limiter: rate.NewLimiter(0, 1)})
	}
	devices := newMCPDevices(grants)
	for i := range grants {
		if !devices.allowRequest() {
			t.Fatalf("第 %d 个请求提前被拒绝", i+1)
		}
	}
	if devices.allowRequest() {
		t.Fatal("超出总限额的请求仍然通过")
	}
}

func TestMCPDeviceNameCannotMoveBetweenOfflinePeers(t *testing.T) {
	first := &publicGrant{name: "前台"}
	second := &publicGrant{name: "前台"}
	a := newMCPDevices([]*publicGrant{first, nil})
	b := newMCPDevices([]*publicGrant{nil, second})
	if a == nil || b == nil {
		t.Fatal("仍有一台在线时必须能列出设备")
	}
	for name := range a.targets {
		if b.targets[name] != nil {
			t.Fatalf("同名电脑轮流上线后，旧名称 %q 被错误复用", name)
		}
	}
	if a.targets["前台 #1"] != first || b.targets["前台 #2"] != second {
		t.Fatal("设备的编号应绑定到组合令牌中的位置")
	}
}

func TestMCPBundleAuthorization(t *testing.T) {
	const url = "https://test.invalid/mcp"
	store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), func() config.ServerConfig { return config.ServerConfig{Token: "test"} })
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: store}
	s.mcp.active.Store(&mcpEndpoint{url: url})
	register := func(ch string) (string, *publicGrant) {
		token := strings.Repeat(ch, 16) + "." + strings.Repeat(ch, 64)
		c := &Control{server: s, mcpAllowed: true, info: &msg.Message{Token: "test"}, closed: make(chan struct{})}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		g := &publicGrant{name: "办公室", owner: c, modern: true, url: url, hash: diagnostics.GrantHash(token), ctx: ctx, cancel: cancel}
		c.mcpGrant = g
		s.mcp.grants.Store(g.hash, g)
		return token, g
	}
	a, first := register("a")
	b, second := register("b")
	missing := strings.Repeat("c", 16) + "." + strings.Repeat("d", 64)
	auth := func(tokens ...string) *mcpDevices {
		r := httptest.NewRequest("POST", url, nil)
		for _, token := range tokens {
			r.Header.Add("Authorization", "Bearer "+token)
		}
		return s.authenticateMCP(r)
	}
	for _, token := range []string{"", missing, a + "~", a + "~" + a, a + "~invalid", a + "~" + strings.Repeat("z", 16) + "." + strings.Repeat("a", 64), strings.Repeat(a+"~", 32) + b} {
		if auth(token) != nil {
			t.Error("接受了无效组合凭据")
		}
	}
	if auth(a, b) != nil {
		t.Fatal("接受了重复认证头")
	}
	if got := auth(a); got == nil || len(got.targets) != 1 || got.targets["办公室"] != first || got.profile.multi {
		t.Fatal("单机凭据未隔离")
	}
	bundle := a + "~" + missing + "~" + b
	got := auth(bundle)
	if got == nil || got.targets["办公室 #1"] != first || got.targets["办公室 #3"] != second || got.targets["办公室"] != nil {
		t.Fatal("同名设备未按原始位置区分")
	}
	first.owner.revokeMCP(first.hash)
	got = auth(bundle)
	if got == nil || !got.profile.multi || len(got.targets) != 1 || got.targets["办公室 #3"] != second || auth(a) != nil {
		t.Fatal("撤销一台影响了其他设备或允许省略目标")
	}
	s.mcp.active.Store(&mcpEndpoint{url: "https://new.invalid/mcp"})
	if auth(bundle) != nil {
		t.Fatal("入口变更后旧凭据继续有效")
	}
	s.mcp.active.Store(&mcpEndpoint{url: url})
	second.cancel()
	if auth(bundle) != nil {
		t.Fatal("允许过期授权")
	}
}

func TestMCPLegacyAndReadOnlyTools(t *testing.T) {
	g := &publicGrant{}
	if g.allows("get_system_health") || g.allows(diagnostics.GetVPN) || g.allows(diagnostics.RequestDNS) || !g.allows("list_processes") {
		t.Fatal("旧客户端的工具不匹配")
	}
	g.modern = true
	g.policy = diagnostics.Policy{Duration: diagnostics.Permanent}
	if g.allows("run_command") || g.allows(diagnostics.RequestDNS) || g.allows(diagnostics.DNSResult) || !g.allows(diagnostics.GetVPN) {
		t.Fatal("永久授权范围不正确")
	}
}
