package diagnostics

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSessionAuth(t *testing.T) {
	var s Session
	closed := make(chan struct{})
	d, err := s.Start(0, closed)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if !strings.HasPrefix(d.Address, "127.0.0.1:") {
		t.Fatal("非本地地址")
	}
	if _, err = s.Start(0, nil); err == nil {
		t.Fatal("重复开启")
	}
	wrong := d
	wrong.Token = strings.Repeat("a", 64)
	if _, err := wrong.Call(t.Context(), "get_system_info"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("错误令牌 %v", err)
	}
	if _, err := d.Call(t.Context(), "run_command"); err == nil {
		t.Fatal("接受了自定义命令")
	}
	if len(s.Status().Events) != 1 {
		t.Fatal("非法请求进入执行流程")
	}
	s.Stop()
	next, err := s.Start(0, closed)
	if err != nil {
		t.Fatal(err)
	}
	if d.Token == next.Token {
		t.Fatal("复用了令牌")
	}
	next.Certificate = d.Certificate
	if _, err := next.Call(t.Context(), "get_system_info"); err == nil {
		t.Fatal("接受了不匹配的证书")
	}
	close(closed)
	deadline := time.Now().Add(2 * time.Second)
	for s.Status().Address != "" {
		if time.Now().After(deadline) {
			t.Fatal("客户端退出后未关闭")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRejectUnsupportedRequests(t *testing.T) {
	var s Session
	a := &access{ctx: context.Background()}
	s.active = a
	s.status.Expires = time.Now().Add(time.Minute)
	handler := s.handler(a, "test")
	for _, path := range []string{"/v1/run_command", "/v1/list_processes?args=x", "/v1/get_disk_usage"} {
		var body string
		if path == "/v1/get_disk_usage" {
			body = "x"
		}
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer test")
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != 400 {
			t.Errorf("未拒绝 %s: %d", path, w.Code)
		}
	}
	s.status.Expires = time.Now().Add(-time.Minute)
	req := httptest.NewRequest("POST", "/v1/get_system_info", nil)
	req.Header.Set("Authorization", "Bearer test")
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != 403 {
		t.Fatal("未拒绝过期授权")
	}
}
