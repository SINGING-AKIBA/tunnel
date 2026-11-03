package server

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/msg"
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

func newWorkConnTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.DefaultServerConfig()
	store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	return New(store)
}

func newWorkConnTestControl(s *Server) (*Control, net.Conn) {
	serverSide, clientSide := net.Pipe()
	return &Control{server: s, runID: "test-run", conn: serverSide, closed: make(chan struct{})}, clientSide
}

func TestGetWorkConnAcceptsWorkConnHandoff(t *testing.T) {
	s := newWorkConnTestServer(t)
	ctl, peer := newWorkConnTestControl(s)
	defer ctl.conn.Close()
	defer peer.Close()

	result := make(chan net.Conn, 1)
	errResult := make(chan error, 1)
	go func() {
		conn, err := s.GetWorkConnWithCancel(ctl, "test", time.Second, nil)
		if err != nil {
			errResult <- err
			return
		}
		result <- conn
	}()

	request, err := msg.ReadMsg(peer)
	if err != nil {
		t.Fatalf("读取工作连接请求失败: %v", err)
	}
	workServer, workClient := net.Pipe()
	defer workClient.Close()
	go s.handleWorkConn(workServer, &msg.Message{RunID: request.RunID})

	select {
	case conn := <-result:
		_ = conn.Close()
	case err := <-errResult:
		t.Fatalf("工作连接投递失败: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("等待工作连接投递超时")
	}
}

func TestGetWorkConnClosesConnectionArrivingAfterCancellation(t *testing.T) {
	s := newWorkConnTestServer(t)
	ctl, peer := newWorkConnTestControl(s)
	defer ctl.conn.Close()
	defer peer.Close()

	cancel := make(chan struct{})
	errResult := make(chan error, 1)
	go func() {
		_, err := s.GetWorkConnWithCancel(ctl, "test", time.Hour, cancel)
		errResult <- err
	}()
	request, err := msg.ReadMsg(peer)
	if err != nil {
		t.Fatalf("读取工作连接请求失败: %v", err)
	}
	close(cancel)
	select {
	case err := <-errResult:
		if err == nil {
			t.Fatal("取消工作连接请求应返回错误")
		}
	case <-time.After(time.Second):
		t.Fatal("取消工作连接请求未及时返回")
	}

	workServer, workClient := net.Pipe()
	defer workClient.Close()
	s.handleWorkConn(workServer, &msg.Message{RunID: request.RunID})
	_ = workClient.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := workClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("请求取消后迟到的工作连接必须关闭")
	}
}

func TestUDPProxyCloseCancelsPendingWorkConn(t *testing.T) {
	s := newWorkConnTestServer(t)
	ctl, peer := newWorkConnTestControl(s)
	defer ctl.conn.Close()
	defer peer.Close()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		ctl:         ctl,
		name:        "udp-cancel",
		udpConn:     pc,
		closeCh:     make(chan struct{}),
		udpSessions: make(map[string]*udpSession),
		activeConns: make(map[net.Conn]struct{}),
	}
	done := make(chan struct{})
	go func() {
		proxy.acceptUDP(pc)
		close(done)
	}()

	visitor, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	if _, err := visitor.Write([]byte("trigger")); err != nil {
		t.Fatal(err)
	}
	request, err := msg.ReadMsg(peer)
	if err != nil {
		t.Fatalf("读取 UDP 工作连接请求失败: %v", err)
	}
	if request.Type != msg.TypeReqWorkConn {
		t.Fatalf("期望工作连接请求，得到 %q", request.Type)
	}

	proxy.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("关闭 UDP 隧道后，等待工作连接的 acceptUDP 未及时退出")
	}
	s.pendingMu.Lock()
	pending := len(s.pendingWork)
	s.pendingMu.Unlock()
	if pending != 0 {
		t.Fatalf("关闭 UDP 隧道后仍有 %d 个待处理工作连接请求", pending)
	}
}
