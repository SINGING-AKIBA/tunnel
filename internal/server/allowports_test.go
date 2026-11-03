package server

import (
	"path/filepath"
	"testing"

	"tunnel/internal/config"
)

func TestParseAllowPorts(t *testing.T) {
	tests := []struct {
		name string
		spec string
		want int
		bad  bool
	}{
		{name: "空配置不限制"},
		{name: "单端口", spec: "8080", want: 1},
		{name: "多个范围", spec: "2000-3000,4000,5000-6000", want: 3},
		{name: "最大合法端口", spec: "65535", want: 1},
		{name: "非法字符", spec: "abc", bad: true},
		{name: "空白配置", spec: "   ", bad: true},
		{name: "空片段", spec: "1000,,2000", bad: true},
		{name: "尾部空片段", spec: "1000,", bad: true},
		{name: "反向范围", spec: "3000-2000", bad: true},
		{name: "零端口", spec: "0", bad: true},
		{name: "越界端口", spec: "65536", bad: true},
		{name: "超大范围", spec: "1-999999999", bad: true},
		{name: "非法范围端点", spec: "1000-x", bad: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseAllowPorts(tt.spec)
			if tt.bad {
				if err == nil {
					t.Fatalf("期望配置非法，得到范围 %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("合法配置被拒绝: %v", err)
			}
			if len(got) != tt.want {
				t.Fatalf("范围数量错误：期望 %d，得到 %d", tt.want, len(got))
			}
		})
	}
}

func newPortTestServer(t *testing.T, allowPorts string) *Server {
	t.Helper()
	cfg := config.DefaultServerConfig()
	cfg.AllowPorts = allowPorts
	store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), func() config.ServerConfig {
		return cfg
	})
	if err != nil {
		t.Fatalf("创建配置存储失败: %v", err)
	}
	return New(store)
}

func TestReservePortFailsClosedOnInvalidAllowPorts(t *testing.T) {
	for _, spec := range []string{"invalid", "1000,,2000", "65536", "3000-2000", "   "} {
		t.Run(spec, func(t *testing.T) {
			s := newPortTestServer(t, spec)
			if port, err := s.reservePort("test", 0); err == nil {
				t.Fatalf("非法配置不应自动分配端口，得到 %d", port)
			}
			if port, err := s.reservePort("test", 12345); err == nil {
				t.Fatalf("非法配置不应允许指定端口，得到 %d", port)
			}
		})
	}
}

func TestReservePortEnforcesConfiguredRange(t *testing.T) {
	s := newPortTestServer(t, "12345-12346,20000")
	if port, err := s.reservePort("test", 12345); err != nil || port != 12345 {
		t.Fatalf("允许范围内的端口应通过，port=%d err=%v", port, err)
	}
	if port, err := s.reservePort("test", 12347); err == nil {
		t.Fatalf("允许范围外的端口应拒绝，错误返回端口 %d", port)
	}
}

func TestReservePortEmptyAllowPortsKeepsUnlimitedSemantics(t *testing.T) {
	s := newPortTestServer(t, "")
	port, err := s.reservePort("test", 12345)
	if err != nil {
		t.Fatalf("空配置应保留不限制语义: %v", err)
	}
	if port != 12345 {
		t.Fatalf("期望端口 12345，得到 %d", port)
	}
}
