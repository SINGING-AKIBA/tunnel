package integration

import (
	"net"
	"strconv"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

func TestTCPTunnelClosesActiveVisitorOnClientClose(t *testing.T) {
	localPort := freeLoopbackPairPort(t)
	remotePort := freeLoopbackPairPort(t)
	for remotePort == localPort {
		remotePort = freeLoopbackPairPort(t)
	}

	localListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(localPort)))
	if err != nil {
		t.Fatalf("启动内网 TCP 服务失败: %v", err)
	}
	defer localListener.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := localListener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	bindPort := freePort(t)
	token := "tcp-lifecycle-integration-token"
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
		AllowPorts: strconv.Itoa(remotePort),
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
			Name: "tcp-lifecycle", Type: "tcp", LocalIP: "127.0.0.2",
			LocalPort: localPort, RemotePort: remotePort, Enabled: true,
		}},
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "tcp-lifecycle", 10*time.Second)

	visitor, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort)), 5*time.Second)
	if err != nil {
		t.Fatalf("连接 TCP 隧道失败: %v", err)
	}
	defer visitor.Close()

	select {
	case localConn := <-accepted:
		defer localConn.Close()
	case err := <-acceptErr:
		t.Fatalf("内网服务没有接收到访客连接: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("内网服务没有接收到访客连接")
	}

	// 客户端退出会取消本会话工作连接；服务端随后关闭 Proxy 及活动访客连接。
	cli.Close()
	_ = visitor.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := visitor.Read(make([]byte, 1)); err == nil {
		t.Fatal("客户端关闭后，既有 TCP 访客连接仍未关闭")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatalf("客户端关闭后，TCP 访客连接未及时释放: %v", err)
	}
}
