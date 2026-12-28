package diagnostics

import (
	"context"
	"testing"
	"time"
)

func TestDNSRequestRequiresLiveLocalApproval(t *testing.T) {
	var s Session
	p := Policy{Duration: "15m", DisplayName: "笔记本", AllowDNSRequest: true}
	_, _, err := s.StartPublic(t.Context(), "https://example.com/mcp", "grant", p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	s.Acknowledge("grant", p, nil)
	if _, ok := s.QueryPublic("grant", "request_dns_flush"); !ok {
		t.Fatal("未创建申请")
	}
	pending := s.Status().PendingDNS
	if pending == nil || pending.ID == "" || s.DecideDNS("other", true) {
		t.Fatal("确认编号校验失败")
	}
	if _, ok := s.QueryPublic("grant", "request_dns_flush"); ok {
		t.Fatal("允许重复申请")
	}
	if !s.DecideDNS(pending.ID, false) || s.DecideDNS(pending.ID, true) {
		t.Fatal("拒绝后仍可重放申请")
	}
	if _, ok := s.QueryPublic("grant", "request_dns_flush"); ok {
		t.Fatal("未限制申请频率")
	}
	s.Stop()
	if _, _, err := s.StartPublic(context.Background(), "https://example.com/mcp", "new", p); err != nil {
		t.Fatal(err)
	}
	s.Acknowledge("new", p, nil)
	if _, ok := s.QueryPublic("grant", "request_dns_flush"); ok {
		t.Fatal("接受了旧授权")
	}
	if _, ok := s.QueryPublic("new", "request_dns_flush"); !ok {
		t.Fatal("重新授权后无法申请")
	}
	id := s.Status().PendingDNS.ID
	s.mu.Lock()
	s.status.PendingDNS.Expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if s.DecideDNS(id, true) || s.Status().PendingDNS != nil {
		t.Fatal("接受了过期申请")
	}
}

func TestPublicOnlyTasks(t *testing.T) {
	var s Session
	s.VPNStatus = func() VPNStatus { return VPNStatus{State: "disconnected", Mode: "app-proxy"} }
	p := Policy{Duration: "1h"}
	_, _, err := s.StartPublic(t.Context(), "https://example.com/mcp", "grant", p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	s.Acknowledge("grant", p, nil)
	if _, ok := s.QueryPublic("grant", "get_vpn_status"); !ok {
		t.Fatal("未取得 VPN 状态")
	}
	for _, name := range []string{"request_dns_flush", "flush_dns", "run_command", "get_vpn_status --help"} {
		if _, ok := s.QueryPublic("grant", name); ok {
			t.Errorf("允许了未授权操作 %q", name)
		}
	}
}
