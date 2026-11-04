package server

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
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
	return &Control{server: s, runID: "test-run", conn: serverSide, closed: make(chan struct{}), proxies: make(map[string]*Proxy)}, clientSide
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

func freeTCPTestPort(t *testing.T) int {
	t.Helper()
	ports := freeTCPTestRange(t, 1)
	return ports[0]
}

func freeTCPTestRange(t *testing.T, count int) []int {
	t.Helper()
	for attempt := 0; attempt < 100; attempt++ {
		first, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		start := first.Addr().(*net.TCPAddr).Port
		_ = first.Close()
		listeners := make([]net.Listener, 0, count)
		ports := make([]int, 0, count)
		valid := true
		for port := start; port < start+count; port++ {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				valid = false
				break
			}
			listeners = append(listeners, ln)
			ports = append(ports, port)
		}
		for _, ln := range listeners {
			_ = ln.Close()
		}
		if valid {
			return ports
		}
	}
	t.Fatal("无法申请连续的 TCP 测试端口")
	return nil
}

func newFTPGroupTestControl(t *testing.T, allowPorts string) (*Server, *Control, net.Conn) {
	t.Helper()
	cfg := config.DefaultServerConfig()
	cfg.BindAddr = "127.0.0.1"
	cfg.AllowPorts = allowPorts
	store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), func() config.ServerConfig {
		return cfg
	})
	if err != nil {
		t.Fatal(err)
	}
	s := New(store)
	ctl, peer := newWorkConnTestControl(s)
	return s, ctl, peer
}

func ftpGroupTestConfigs(controlPort, start, end int) []*msg.ProxyConf {
	members := []*msg.ProxyConf{{
		Name: "ftp", Group: "ftp", AppProtocol: "ftp-control",
		Type: "tcp", LocalIP: "127.0.0.2", LocalPort: 21,
		RemotePort: controlPort, PassivePortStart: start,
		PassivePortEnd: end, Enabled: true,
	}}
	for port := start; port <= end; port++ {
		members = append(members, &msg.ProxyConf{
			Name: fmt.Sprintf("ftp-pasv-%d", port), Group: "ftp",
			AppProtocol: "ftp-passive", Type: "tcp",
			LocalIP: "127.0.0.2", LocalPort: port, RemotePort: port,
			Enabled: true,
		})
	}
	return members
}

func TestFTPGroupRegistrationRollsBackAllPortsOnFailure(t *testing.T) {
	ports := freeTCPTestRange(t, 3)
	controlPort, passiveStart, passiveEnd := ports[0], ports[1], ports[2]
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", passiveEnd))
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()

	allowPorts := fmt.Sprintf("%d,%d,%d", controlPort, passiveStart, passiveEnd)
	s, ctl, peer := newFTPGroupTestControl(t, allowPorts)
	defer ctl.Close()
	defer peer.Close()

	members := ftpGroupTestConfigs(controlPort, passiveStart, passiveEnd)
	if err := validateFTPGroup("ftp", members); err != nil {
		t.Fatalf("合法 FTP 端口组被拒绝: %v", err)
	}
	if err := ctl.addProxyGroup(members); err == nil {
		t.Fatal("被占用的被动端口应导致整个 FTP 端口组创建失败")
	}
	if got := ctl.ProxyCount(); got != 0 {
		t.Fatalf("端口组失败后不应留下部分隧道，仍有 %d 条", got)
	}
	s.portMu.Lock()
	remaining := len(s.portUsed)
	s.portMu.Unlock()
	if remaining != 0 {
		t.Fatalf("端口组回滚后仍有 %d 个端口被占用", remaining)
	}

	for _, port := range []int{controlPort, passiveStart} {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatalf("回滚后端口 %d 应重新可用: %v", port, err)
		}
		_ = ln.Close()
	}
}

func TestFTPGroupRegistrationRejectsIncompleteRange(t *testing.T) {
	members := ftpGroupTestConfigs(21000, 51000, 51001)
	members = members[:2]
	if err := validateFTPGroup("ftp", members); err == nil {
		t.Fatal("缺少一个被动端口映射时必须拒绝整个 FTP 端口组")
	}
}

func TestFTPGroupRegistrationCreatesAndReleasesAllPorts(t *testing.T) {
	ports := freeTCPTestRange(t, 3)
	controlPort, passiveStart, passiveEnd := ports[0], ports[1], ports[2]
	allowPorts := fmt.Sprintf("%d,%d,%d", controlPort, passiveStart, passiveEnd)
	s, ctl, peer := newFTPGroupTestControl(t, allowPorts)
	defer peer.Close()

	members := ftpGroupTestConfigs(controlPort, passiveStart, passiveEnd)
	if err := ctl.addProxyGroup(members); err != nil {
		t.Fatalf("建立合法 FTP 端口组失败: %v", err)
	}
	if got := ctl.ProxyCount(); got != len(members) {
		t.Fatalf("FTP 端口组隧道数量错误: got=%d want=%d", got, len(members))
	}
	ctl.Close()
	s.portMu.Lock()
	remaining := len(s.portUsed)
	s.portMu.Unlock()
	if remaining != 0 {
		t.Fatalf("关闭 FTP 端口组后仍有 %d 个远端端口未释放", remaining)
	}
}

func TestGetWorkConnClosesConnectionRacingCancellationAfterDispatch(t *testing.T) {
	s := newWorkConnTestServer(t)
	ctl, peer := newWorkConnTestControl(s)
	defer ctl.conn.Close()
	defer peer.Close()

	type result struct {
		conn net.Conn
		err  error
	}
	cancel := make(chan struct{})
	resultCh := make(chan result, 1)
	go func() {
		conn, err := s.GetWorkConnWithCancel(ctl, "test", time.Hour, cancel)
		resultCh <- result{conn: conn, err: err}
	}()

	request, err := msg.ReadMsg(peer)
	if err != nil {
		t.Fatalf("读取工作连接请求失败: %v", err)
	}

	workServer, workClient := net.Pipe()
	handlerDone := make(chan struct{})
	go func() {
		s.handleWorkConn(workServer, &msg.Message{RunID: request.RunID})
		close(handlerDone)
	}()

	// 回连取走 pending 项后，连接交付与取消可能同时就绪。
	// 两种结果都合法：交付先完成时由调用方负责关闭；取消先完成时服务端负责关闭。
	deadline := time.Now().Add(time.Second)
	for {
		s.pendingMu.Lock()
		_, stillPending := s.pendingWork[request.RunID]
		s.pendingMu.Unlock()
		if !stillPending {
			break
		}
		if time.Now().After(deadline) {
			_ = workClient.Close()
			t.Fatal("工作连接没有进入待投递状态")
		}
		time.Sleep(time.Millisecond)
	}

	close(cancel)
	select {
	case got := <-resultCh:
		if got.err == nil {
			if got.conn == nil {
				t.Fatal("成功交付工作连接时不能返回 nil")
			}
			_ = got.conn.Close()
		} else if got.conn != nil {
			_ = got.conn.Close()
			t.Fatalf("工作连接请求失败时不应返回连接: %v", got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("取消工作连接请求未及时返回")
	}

	_ = workClient.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := workClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("交付/取消竞态结束后，工作连接必须由所有者关闭")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatalf("竞态工作连接未及时释放: %v", err)
	}

	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("工作连接投递协程在请求取消后仍被阻塞")
	}
	_ = workClient.Close()
}

func TestGetWorkConnClosesConnectionArrivingAfterTimeout(t *testing.T) {
	s := newWorkConnTestServer(t)
	ctl, peer := newWorkConnTestControl(s)
	defer ctl.conn.Close()
	defer peer.Close()

	resultCh := make(chan error, 1)
	go func() {
		_, err := s.GetWorkConnWithCancel(ctl, "test", 200*time.Millisecond, nil)
		resultCh <- err
	}()

	request, err := msg.ReadMsg(peer)
	if err != nil {
		t.Fatalf("读取工作连接请求失败: %v", err)
	}
	select {
	case err := <-resultCh:
		if err == nil || !strings.Contains(err.Error(), "超时") {
			t.Fatalf("等待工作连接应以超时结束，得到 %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("工作连接请求没有按时超时")
	}

	workServer, workClient := net.Pipe()
	defer workClient.Close()
	s.handleWorkConn(workServer, &msg.Message{RunID: request.RunID})
	_ = workClient.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := workClient.Read(make([]byte, 1)); err == nil {
		t.Fatal("超时后到达的工作连接必须立即关闭")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatalf("超时后的迟到工作连接没有及时释放: %v", err)
	}
}
func TestControlRejectsProxyRegistrationAfterClose(t *testing.T) {
	s := newWorkConnTestServer(t)
	ctl, peer := newWorkConnTestControl(s)
	defer peer.Close()
	defer ctl.conn.Close()

	ctl.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	proxy := &Proxy{
		ctl:         ctl,
		name:        "late-proxy",
		remotePort:  port,
		listener:    listener,
		closeCh:     make(chan struct{}),
		activeConns: make(map[net.Conn]struct{}),
	}
	if err := ctl.registerProxy("late-proxy", proxy); err == nil {
		t.Fatal("控制连接关闭后不应再登记新隧道")
	}
	if ctl.ProxyCount() != 0 {
		t.Fatalf("关闭后的控制连接不应保留隧道，当前数量 %d", ctl.ProxyCount())
	}
	if _, err := listener.Accept(); err == nil {
		t.Fatal("拒绝登记时必须关闭已经创建的监听器")
	}
}

func TestUpdateServerSettingsMergesChangesAgainstBaseline(t *testing.T) {
	store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), config.DefaultServerConfig)
	if err != nil {
		t.Fatal(err)
	}
	baseline := store.Get()

	// 模拟另一个管理请求先更新了端口策略。
	if err := store.Update(func(cfg *config.ServerConfig) {
		cfg.AllowPorts = "20000-20100"
		cfg.MaxPortsPerClient = 12
	}); err != nil {
		t.Fatal(err)
	}

	incoming := baseline
	incoming.BindPort = 7123
	incoming.DashboardPwd = "********"
	incoming.Token = "********"
	needRestart, err := updateServerSettings(store, baseline, incoming)
	if err != nil {
		t.Fatalf("合并服务端设置失败: %v", err)
	}
	if !needRestart {
		t.Fatal("修改 bindPort 应提示需要重启")
	}

	got := store.Get()
	if got.BindPort != 7123 {
		t.Fatalf("未应用页面修改的 bindPort: %d", got.BindPort)
	}
	if got.AllowPorts != "20000-20100" || got.MaxPortsPerClient != 12 {
		t.Fatalf("旧页面快照覆盖了并发更新的端口策略: %+v", got)
	}
	if got.Token != baseline.Token || got.DashboardPwd != baseline.DashboardPwd {
		t.Fatal("密码占位符不应覆盖当前凭据")
	}
}

func TestUpdateServerSettingsRequiresRestartForBindAddresses(t *testing.T) {
	store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), config.DefaultServerConfig)
	if err != nil {
		t.Fatal(err)
	}
	baseline := store.Get()
	incoming := baseline
	incoming.BindAddr = "127.0.0.1"
	incoming.DashboardAddr = "0.0.0.0"

	needRestart, err := updateServerSettings(store, baseline, incoming)
	if err != nil {
		t.Fatal(err)
	}
	if !needRestart {
		t.Fatal("修改 bindAddr 或 dashboardAddr 应提示需要重启")
	}
}

func TestReservePortSeparatesTCPAndUDPNamespaces(t *testing.T) {
	const port = 12345
	s := newPortTestServer(t, "12345")

	if got, err := s.reservePort("tcp-run", port, "tcp"); err != nil || got != port {
		t.Fatalf("TCP 应能占用端口 %d，got=%d err=%v", port, got, err)
	}
	if got, err := s.reservePort("udp-run", port, "udp"); err != nil || got != port {
		t.Fatalf("UDP 应能同时占用同数字端口 %d，got=%d err=%v", port, got, err)
	}
	if _, err := s.reservePort("tcp-run", port, "tcp"); err == nil {
		t.Fatal("同一传输协议内，端口已占用时即使 owner 相同也必须拒绝重复登记")
	}

	s.releasePort("tcp-run", port, "tcp")
	if got, err := s.reservePort("tcp-run-2", port, "tcp"); err != nil || got != port {
		t.Fatalf("释放 TCP 端口后应允许重新分配，got=%d err=%v", got, err)
	}
	if _, err := s.reservePort("udp-run-2", port, "udp"); err == nil {
		t.Fatal("释放 TCP 端口不能释放仍被占用的 UDP 端口")
	}
	s.releasePort("tcp-run-2", port, "tcp")
	s.releasePort("udp-run", port, "udp")
}

func TestReserveUDPPortDoesNotDependOnTCPAvailability(t *testing.T) {
	port := freeTCPTestPort(t)
	tcpListener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()

	s := newPortTestServer(t, fmt.Sprintf("%d", port))
	got, err := s.reservePort("udp-run", 0, "udp")
	if err != nil {
		t.Fatalf("TCP 已监听同数字端口时，UDP 仍应可分配: %v", err)
	}
	if got != port {
		t.Fatalf("UDP 应分配指定范围内的空闲 UDP 端口 %d，得到 %d", port, got)
	}
}
