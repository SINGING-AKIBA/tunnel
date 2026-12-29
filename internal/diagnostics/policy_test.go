package diagnostics

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestPublicAuthorizationExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Session
		defer s.Stop()
		p := Policy{Duration: "15m", AllowDNSRequest: true}
		ctx, _, err := s.StartPublic(context.Background(), "https://example.com/mcp", "grant", p)
		if err != nil {
			t.Fatal(err)
		}
		s.Acknowledge("grant", p, nil)
		time.Sleep(15*time.Minute - time.Second)
		if _, ok := s.QueryPublic("grant", RequestDNS); !ok {
			t.Fatal("授权提前失效")
		}
		req := s.Status().PendingDNS
		if req == nil || req.Expires.After(s.Status().Expires) {
			t.Fatal("申请截止时间超过授权期限")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if ctx.Err() == nil || s.Status().Address != "" || s.DecideDNS(req.ID, true) {
			t.Fatal("到期后仍能操作")
		}
		if _, ok := s.QueryPublic("grant", "get_system_info"); ok {
			t.Fatal("授权到期后仍能查询")
		}
	})
}

func TestPublicPolicy(t *testing.T) {
	for value, want := range map[string]time.Duration{"": time.Hour, "15m": 15 * time.Minute, "1h": time.Hour, "8h": 8 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "permanent": 0} {
		p := Policy{Duration: value, DisplayName: "上海 2-工作站"}
		ctx, cancel, err := p.Context(context.Background())
		if err != nil {
			t.Fatalf("%q: %v", value, err)
		}
		d, ok := ctx.Deadline()
		if ok != (want != 0) || ok && (time.Until(d) > want || time.Until(d) < want-time.Second) {
			t.Errorf("授权 %q 的到期时间错误 %v", value, d)
		}
		cancel()
	}
	for _, p := range []Policy{{Duration: "0"}, {Duration: "99d"}, {Duration: "permanent", AllowDNSRequest: true}, {DisplayName: "bad\nname"}, {DisplayName: " * "}} {
		if _, cancel, err := p.Context(context.Background()); err == nil {
			cancel()
			t.Errorf("接受了无效授权 %#v", p)
		}
	}
}

func TestPublicGrantConfirmationAndDisconnect(t *testing.T) {
	var s Session
	parent, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	p := Policy{Duration: "permanent", DisplayName: "测试机"}
	ctx, ready, err := s.StartPublic(parent, "https://example.com/mcp", "hash", p)
	if err != nil {
		t.Fatal(err)
	}
	s.Acknowledge("hash", Policy{}, nil)
	select {
	case <-ready:
		t.Fatal("接受了与本机策略不一致的确认")
	default:
	}
	if _, ok := s.QueryPublic("hash", "get_system_info"); ok {
		t.Fatal("确认前仍能查询")
	}
	s.Acknowledge("hash", p, nil)
	select {
	case <-ready:
	default:
		t.Fatal("没有收到确认")
	}
	if _, ok := s.QueryPublic("hash", "get_system_info"); !ok {
		t.Fatal("永久只读查询失败")
	}
	if _, ok := s.QueryPublic("hash", "request_dns_flush"); ok {
		t.Fatal("永久授权发起了刷新申请")
	}
	disconnect()
	<-ctx.Done()
	if _, ok := s.QueryPublic("hash", "get_system_info"); ok {
		t.Fatal("断开后仍然能查询")
	}
}

func TestPublicRevokeDiscardsInFlightResult(t *testing.T) {
	var s Session
	entered, release := make(chan struct{}), make(chan struct{})
	s.VPNStatus = func() VPNStatus {
		close(entered)
		<-release
		return VPNStatus{State: "connected"}
	}
	p := Policy{Duration: Permanent}
	if _, _, err := s.StartPublic(t.Context(), "https://example.com/mcp", "grant", p); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	s.Acknowledge("grant", p, nil)
	done := make(chan bool, 1)
	go func() {
		result, ok := s.QueryPublic("grant", GetVPN)
		done <- ok || result.Output != ""
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("查询没有开始")
	}
	s.Stop()
	if _, _, err := s.StartPublic(t.Context(), "https://example.com/mcp", "grant", p); err != nil {
		close(release)
		t.Fatal(err)
	}
	s.Acknowledge("grant", p, nil)
	close(release)
	if <-done {
		t.Fatal("授权已撤销，仍然返回了旧会话的查询结果")
	}
}
