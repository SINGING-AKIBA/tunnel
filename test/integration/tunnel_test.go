package integration

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

// startInnerService 启动一个回显服务，作为被穿透的内网目标。
func startInnerService(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动内网服务失败: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// 回显：原样返回收到的数据，并加上前缀便于断言
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	return port, func() { _ = ln.Close() }
}

// freePort 申请一个空闲端口。
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("申请空闲端口失败: %v", err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

// waitStatus 轮询等待客户端达到目标状态。
func waitStatus(t *testing.T, c *client.Client, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c.Status() == want {
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("等待客户端状态 %q 超时，当前=%q err=%q", want, c.Status(), c.LastError())
}

// waitProxyOnline 轮询等待指定隧道建立成功。
func waitProxyOnline(t *testing.T, c *client.Client, name string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, p := range c.ProxyStatuses() {
			if p.Name == name && p.Online {
				return
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	var detail string
	for _, p := range c.ProxyStatuses() {
		if p.Name == name {
			detail = fmt.Sprintf("online=%v err=%q", p.Online, p.Error)
		}
	}
	t.Fatalf("等待隧道 %q 上线超时 %s", name, detail)
}

// TestTCPTunnelEndToEnd 验证 TCP 多端口映射的完整链路：
// 访客 -> 服务端远端端口 -> 客户端工作连接 -> 内网服务。
func TestTCPTunnelEndToEnd(t *testing.T) {
	innerPort, stopInner := startInnerService(t)
	defer stopInner()

	bindPort := freePort(t)
	remotePort1 := freePort(t)
	remotePort2 := freePort(t)
	token := "test-token-123"

	// ---------- 服务端 ----------
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		Token:         token,
		LogLevel:      "error",
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()

	// 等服务端监听就绪
	waitListen(t, bindPort)

	// ---------- 客户端：配置两条 TCP 映射 ----------
	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    bindPort,
		Token:         token,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
		Proxies: []*msg.ProxyConf{
			{Name: "tcp-1", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: innerPort, RemotePort: remotePort1, Enabled: true},
			{Name: "tcp-2", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: innerPort, RemotePort: remotePort2, Enabled: true},
		},
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()

	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "tcp-1", 10*time.Second)
	waitProxyOnline(t, cli, "tcp-2", 10*time.Second)

	// ---------- 访客访问两条隧道，验证多端口映射均生效 ----------
	for i, rp := range []int{remotePort1, remotePort2} {
		payload := fmt.Sprintf("hello-tunnel-%d", i)
		got, err := echoThrough(rp, payload)
		if err != nil {
			t.Fatalf("隧道 %d 访问失败: %v", rp, err)
		}
		if got != payload {
			t.Fatalf("隧道 %d 数据不一致: 期望 %q 实际 %q", rp, payload, got)
		}
		t.Logf("隧道远端端口 %d 穿透成功，回显 %q", rp, got)
	}

	// ---------- 并发连接压测 ----------
	const concurrency = 12
	errCh := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		go func(n int) {
			p := fmt.Sprintf("concurrent-%d", n)
			g, err := echoThrough(remotePort1, p)
			if err != nil {
				errCh <- fmt.Errorf("并发 %d 失败: %w", n, err)
				return
			}
			if g != p {
				errCh <- fmt.Errorf("并发 %d 数据错乱: 期望 %q 实际 %q", n, p, g)
				return
			}
			errCh <- nil
		}(i)
	}
	for i := 0; i < concurrency; i++ {
		if err := <-errCh; err != nil {
			t.Error(err)
		}
	}

	// ---------- 流量统计应有累加 ----------
	stats := cli.ProxyStatuses()
	var totalConn uint64
	for _, s := range stats {
		totalConn += s.Conns
	}
	if totalConn == 0 {
		t.Errorf("期望连接数统计大于 0，实际为 0")
	}
	t.Logf("客户端侧累计连接数统计 = %d", totalConn)
}

// TestTCPTunnelClientCloseClosesActiveVisitorConnection 验证客户端退出时服务端会关闭活动访客连接。
func TestTCPTunnelClientCloseClosesActiveVisitorConnection(t *testing.T) {
	innerPort, stopInner := startInnerService(t)
	defer stopInner()

	bindPort := freePort(t)
	remotePort := freePort(t)
	token := "client-close-integration-token"
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error",
		Proxies: []*msg.ProxyConf{{
			Name: "close-active", Type: "tcp", LocalIP: "127.0.0.1",
			LocalPort: innerPort, RemotePort: remotePort, Enabled: true,
		}},
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "close-active", 10*time.Second)

	visitor, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort)), 5*time.Second)
	if err != nil {
		t.Fatalf("连接远端隧道失败: %v", err)
	}
	defer visitor.Close()
	_ = visitor.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := visitor.Write([]byte("before-close")); err != nil {
		t.Fatalf("发送测试数据失败: %v", err)
	}
	echo := make([]byte, len("before-close"))
	if _, err := io.ReadFull(visitor, echo); err != nil || string(echo) != "before-close" {
		t.Fatalf("关闭前隧道回显失败: data=%q err=%v", echo, err)
	}

	cli.Close()
	_ = visitor.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = visitor.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("客户端关闭后活动访客连接仍可读取")
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatalf("客户端关闭后访客连接没有及时释放: %v", err)
	}
}

// TestAutoPortAllocation 验证远端端口填 0 时由服务端自动分配。
func TestAutoPortAllocation(t *testing.T) {
	innerPort, stopInner := startInnerService(t)
	defer stopInner()

	bindPort := freePort(t)

	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
		AllowPorts:    "40000-41000",
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
		Proxies: []*msg.ProxyConf{
			{Name: "auto", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: innerPort, RemotePort: 0, Enabled: true},
		},
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()

	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "auto", 15*time.Second)

	// 服务端应已分配一个端口并被监听
	proxies := srv.Hub().All()
	if len(proxies) != 1 {
		t.Fatalf("期望服务端有 1 个客户端，实际 %d", len(proxies))
	}
	list := proxies[0].Proxies()
	if len(list) != 1 {
		t.Fatalf("期望 1 条隧道，实际 %d", len(list))
	}
	allocated := list[0].RemotePort()
	if allocated < 40000 || allocated > 41000 {
		t.Fatalf("自动分配端口 %d 不在 allowPorts 范围 40000-41000 内", allocated)
	}
	t.Logf("服务端自动分配远端端口 = %d", allocated)
	status := cli.ProxyStatuses()
	wantAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(allocated))
	if len(status) != 1 || status[0].RemoteAddr != wantAddr || status[0].RemotePort != allocated {
		t.Fatalf("客户端未收到实际访问地址 %s: %+v", wantAddr, status)
	}
	if cli.Config().Proxies[0].RemotePort != 0 {
		t.Fatal("运行时端口不应覆盖用户的自动分配设置")
	}

	got, err := echoThrough(allocated, "auto-port-ok")
	if err != nil {
		t.Fatalf("自动分配端口穿透失败: %v", err)
	}
	if got != "auto-port-ok" {
		t.Fatalf("数据不一致: %q", got)
	}
}

// TestWrongTokenRejected 验证令牌错误时服务端拒绝接入。
func TestWrongTokenRejected(t *testing.T) {
	bindPort := freePort(t)

	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		Token:         "correct-token",
		LogLevel:      "error",
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    bindPort,
		Token:         "wrong-token",
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()

	// 客户端不应进入 online 状态
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status() == client.StatusOnline {
			t.Fatal("令牌错误的客户端不应连接成功")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if srv.Hub().Count() != 0 {
		t.Fatalf("服务端不应记录该客户端，实际 %d", srv.Hub().Count())
	}
	t.Logf("令牌校验生效，错误令牌被拒绝（状态=%s）", cli.Status())
}

// TestMultiClientIsolation 验证多客户端接入时隧道相互隔离。
func TestMultiClientIsolation(t *testing.T) {
	innerPort, stopInner := startInnerService(t)
	defer stopInner()

	bindPort := freePort(t)
	rp1 := freePort(t)
	rp2 := freePort(t)

	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bindPort)

	mkClient := func(name string, rp int) *client.Client {
		st := newCliStore(t, config.ClientConfig{
			ServerAddr:    "127.0.0.1",
			ServerPort:    bindPort,
			DashboardPort: freePort(t),
			DashboardUser: "admin",
			DashboardPwd:  "admin",
			LogLevel:      "error",
			Proxies: []*msg.ProxyConf{
				{Name: name, Type: "tcp", LocalIP: "127.0.0.1", LocalPort: innerPort, RemotePort: rp, Enabled: true},
			},
		})
		c := client.New(st)
		go c.Run()
		return c
	}

	c1 := mkClient("cli1-tunnel", rp1)
	defer c1.Close()
	c2 := mkClient("cli2-tunnel", rp2)
	defer c2.Close()

	waitStatus(t, c1, client.StatusOnline, 10*time.Second)
	waitStatus(t, c2, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, c1, "cli1-tunnel", 10*time.Second)
	waitProxyOnline(t, c2, "cli2-tunnel", 10*time.Second)

	if srv.Hub().Count() != 2 {
		t.Fatalf("期望服务端有 2 个客户端，实际 %d", srv.Hub().Count())
	}

	// 两条隧道各自独立可用
	for _, tc := range []struct {
		port    int
		payload string
	}{{rp1, "from-client-1"}, {rp2, "from-client-2"}} {
		got, err := echoThrough(tc.port, tc.payload)
		if err != nil {
			t.Fatalf("端口 %d 穿透失败: %v", tc.port, err)
		}
		if got != tc.payload {
			t.Fatalf("端口 %d 数据串流: 期望 %q 实际 %q", tc.port, tc.payload, got)
		}
	}

	// 断开客户端 1，客户端 2 应不受影响
	c1.Close()
	time.Sleep(600 * time.Millisecond)

	if _, err := echoThrough(rp1, "should-fail"); err == nil {
		t.Error("客户端 1 已断开，其隧道端口应不可访问")
	} else {
		t.Logf("客户端 1 断开后其隧道已关闭: %v", err)
	}

	got, err := echoThrough(rp2, "client-2-still-alive")
	if err != nil {
		t.Fatalf("客户端 2 应不受影响，但访问失败: %v", err)
	}
	if got != "client-2-still-alive" {
		t.Fatalf("客户端 2 数据异常: %q", got)
	}
	t.Log("多客户端隔离验证通过")
}

// TestProxyDisableEnable 验证隧道停用后端口释放、重新启用后可再次访问。
func TestProxyDisableEnable(t *testing.T) {
	innerPort, stopInner := startInnerService(t)
	defer stopInner()

	bindPort := freePort(t)
	rp := freePort(t)

	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
		Proxies: []*msg.ProxyConf{
			{Name: "toggle", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: innerPort, RemotePort: rp, Enabled: true},
		},
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()

	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "toggle", 10*time.Second)

	if _, err := echoThrough(rp, "before-disable"); err != nil {
		t.Fatalf("停用前应可访问: %v", err)
	}

	// 停用隧道
	if err := cliStore.Set(config.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    bindPort,
		DashboardPort: cli.Config().DashboardPort,
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
		Proxies: []*msg.ProxyConf{
			{Name: "toggle", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: innerPort, RemotePort: rp, Enabled: false},
		},
	}); err != nil {
		t.Fatalf("写入停用配置失败: %v", err)
	}
	cli.Reload()

	// 等待服务端释放该端口
	deadline := time.Now().Add(6 * time.Second)
	released := false
	for time.Now().Before(deadline) {
		if len(srv.Hub().All()) == 0 || srv.Hub().All()[0].ProxyCount() == 0 {
			released = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !released {
		t.Fatal("停用后服务端未释放隧道")
	}

	if _, err := echoThrough(rp, "after-disable"); err == nil {
		t.Error("停用后隧道端口应不可访问")
	} else {
		t.Logf("停用后端口已释放: %v", err)
	}

	// 重新启用
	if err := cliStore.Set(config.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    bindPort,
		DashboardPort: cli.Config().DashboardPort,
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
		Proxies: []*msg.ProxyConf{
			{Name: "toggle", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: innerPort, RemotePort: rp, Enabled: true},
		},
	}); err != nil {
		t.Fatalf("写入启用配置失败: %v", err)
	}
	cli.Reload()

	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "toggle", 10*time.Second)

	got, err := echoThrough(rp, "after-enable")
	if err != nil {
		t.Fatalf("重新启用后应可访问: %v", err)
	}
	if got != "after-enable" {
		t.Fatalf("重新启用后数据异常: %q", got)
	}
	t.Log("隧道停用/启用切换验证通过")
}

// ============================================================
// 测试辅助
// ============================================================

// echoThrough 连接远端端口，发送数据并读回。
func echoThrough(port int, payload string) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		return "", fmt.Errorf("写入失败: %w", err)
	}

	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return "", fmt.Errorf("读取回显失败: %w", err)
	}
	return string(buf), nil
}

// waitListen 等待端口进入可连接状态。
func waitListen(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(60 * time.Millisecond)
	}
	t.Fatalf("等待端口 %d 就绪超时", port)
}

// startInnerUDPService 启动一个 UDP 回显服务，保持一个输入数据报对应一个输出数据报。
func startInnerUDPService(t *testing.T) (int, func()) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("解析 UDP 地址失败: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("启动内网 UDP 服务失败: %v", err)
	}
	go func() {
		buf := make([]byte, 65507)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := conn.WriteToUDP(buf[:n], remote); err != nil {
				return
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port, func() { _ = conn.Close() }
}

// freeUDPPort 申请一个空闲 UDP 端口。
func freeUDPPort(t *testing.T) int {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("解析 UDP 地址失败: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("申请 UDP 端口失败: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	return port
}

// TestUDPTunnelPreservesDatagramBoundaries 验证 UDP 数据报经过 TCP 工作连接封帧后仍保持边界。
func TestUDPTunnelPreservesDatagramBoundaries(t *testing.T) {
	innerPort, stopInner := startInnerUDPService(t)
	defer stopInner()

	bindPort := freePort(t)
	remotePort := freeUDPPort(t)
	token := "udp-test-token"

	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error",
		Proxies: []*msg.ProxyConf{{
			Name: "udp-echo", Type: "udp", LocalIP: "127.0.0.1",
			LocalPort: innerPort, RemotePort: remotePort, Enabled: true,
		}},
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "udp-echo", 10*time.Second)

	remoteAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort)))
	if err != nil {
		t.Fatalf("解析远端 UDP 地址失败: %v", err)
	}
	conn, err := net.DialUDP("udp", nil, remoteAddr)
	if err != nil {
		t.Fatalf("连接远端 UDP 隧道失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	packets := [][]byte{
		[]byte("first"),
		{},
		[]byte("a different length datagram"),
		make([]byte, msg.MaxDatagramPayload),
	}
	for i := range packets[3] {
		packets[3][i] = byte(i % 251)
	}
	conn2, err := net.DialUDP("udp", nil, remoteAddr)
	if err != nil {
		t.Fatalf("创建第二个 UDP 访客失败: %v", err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(8 * time.Second))

	for i, want := range packets {
		if _, err := conn.Write(want); err != nil {
			t.Fatalf("访客 1 发送第 %d 个数据报失败: %v", i, err)
		}
		other := []byte(fmt.Sprintf("visitor-2-packet-%d", i))
		if _, err := conn2.Write(other); err != nil {
			t.Fatalf("访客 2 发送第 %d 个数据报失败: %v", i, err)
		}
		for visitor, item := range []struct {
			conn *net.UDPConn
			want []byte
		}{{conn, want}, {conn2, other}} {
			buf := make([]byte, msg.MaxDatagramPayload)
			n, err := item.conn.Read(buf)
			if err != nil {
				t.Fatalf("访客 %d 读取第 %d 个回显数据报失败: %v", visitor+1, i, err)
			}
			if !bytes.Equal(buf[:n], item.want) {
				t.Fatalf("访客 %d 第 %d 个数据报串包: got=%d bytes want=%d bytes", visitor+1, i, n, len(item.want))
			}
		}
	}
}
