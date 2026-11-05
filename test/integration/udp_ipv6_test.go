package integration

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

func freeIPv6Port(t *testing.T, network string) int {
	t.Helper()
	var (
		addr net.Addr
		err  error
	)
	switch network {
	case "tcp":
		var listener net.Listener
		listener, err = net.Listen("tcp6", "[::1]:0")
		if err == nil {
			addr = listener.Addr()
			_ = listener.Close()
		}
	case "udp":
		var packetConn net.PacketConn
		packetConn, err = net.ListenPacket("udp6", "[::1]:0")
		if err == nil {
			addr = packetConn.LocalAddr()
			_ = packetConn.Close()
		}
	default:
		t.Fatalf("不支持的 IPv6 测试网络类型 %q", network)
	}
	if err != nil {
		t.Skipf("当前环境不支持 IPv6 loopback: %v", err)
	}
	switch value := addr.(type) {
	case *net.TCPAddr:
		return value.Port
	case *net.UDPAddr:
		return value.Port
	default:
		t.Fatalf("IPv6 端口地址类型异常: %T", addr)
		return 0
	}
}

func waitIPv6Listen(t *testing.T, port int) {
	t.Helper()
	addr := net.JoinHostPort("::1", strconv.Itoa(port))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp6", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("IPv6 服务端监听端口 %s 超时", addr)
}

func TestUDPTunnelPreservesDatagramsOverIPv6(t *testing.T) {
	inner, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("当前环境不支持 IPv6 UDP loopback: %v", err)
	}
	defer inner.Close()

	go func() {
		buf := make([]byte, msg.MaxDatagramPayload)
		for {
			n, remote, err := inner.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := inner.WriteTo(buf[:n], remote); err != nil {
				return
			}
		}
	}()

	bindPort := freeIPv6Port(t, "tcp")
	remotePort := freeIPv6Port(t, "udp")
	token := "udp-ipv6-integration-token"
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "::1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
		AllowPorts: fmt.Sprintf("%d", remotePort),
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitIPv6Listen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "::1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error",
		Proxies: []*msg.ProxyConf{{
			Name: "udp-ipv6", Type: "udp", LocalIP: "::1",
			LocalPort:  inner.LocalAddr().(*net.UDPAddr).Port,
			RemotePort: remotePort, Enabled: true,
		}},
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "udp-ipv6", 10*time.Second)

	remoteAddr := &net.UDPAddr{IP: net.ParseIP("::1"), Port: remotePort}
	conn, err := net.DialUDP("udp6", nil, remoteAddr)
	if err != nil {
		t.Fatalf("连接 IPv6 UDP 隧道失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	packets := [][]byte{
		[]byte("ipv6-first"),
		{},
		[]byte("ipv6-datagram-with-a-different-length"),
		make([]byte, msg.MaxDatagramPayload),
	}
	for i := range packets[3] {
		packets[3][i] = byte(i % 251)
	}
	for i, want := range packets {
		if _, err := conn.Write(want); err != nil {
			t.Fatalf("发送 IPv6 数据报 %d 失败: %v", i, err)
		}
		buf := make([]byte, msg.MaxDatagramPayload)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("读取 IPv6 回显数据报 %d 失败: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("IPv6 数据报 %d 内容或边界错误: got=%d bytes want=%d bytes", i, n, len(want))
		}
	}

	// IPv6 普通 UDP payload 可超过本隧道统一上限；超限数据报必须丢弃，不能截断。
	oversized := make([]byte, msg.MaxDatagramPayload+1)
	if _, err := conn.Write(oversized); err != nil {
		t.Fatalf("发送超限 IPv6 数据报失败: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if n, err := conn.Read(make([]byte, msg.MaxDatagramPayload)); err == nil {
		t.Fatalf("超限 IPv6 数据报不应被转发，意外收到 %d 字节", n)
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("超限 IPv6 数据报应被静默丢弃，得到 %v", err)
	}
}
