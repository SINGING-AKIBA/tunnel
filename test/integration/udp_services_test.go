package integration

import (
	"bytes"
	"context"
	"encoding/binary"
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

func freeUDPRemotePort(t *testing.T) int {
	t.Helper()
	for attempt := 0; attempt < 50; attempt++ {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := tcp.Addr().(*net.TCPAddr).Port
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
		_ = tcp.Close()
		if err != nil {
			continue
		}
		_ = udp.Close()
		return port
	}
	t.Fatal("无法申请同时可用于 TCP 端口检查和 UDP 监听的远端端口")
	return 0
}

func startDNSUDPResponder(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			response := makeDNSResponse(buf[:n])
			if len(response) > 0 {
				_, _ = conn.WriteToUDP(response, remote)
			}
		}
	}()
	return conn
}

func makeDNSResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	questionCount := int(binary.BigEndian.Uint16(query[4:6]))
	offset := 12
	var queryType uint16
	for i := 0; i < questionCount; i++ {
		for {
			if offset >= len(query) {
				return nil
			}
			labelLen := int(query[offset])
			offset++
			if labelLen == 0 {
				break
			}
			if labelLen&0xc0 != 0 || offset+labelLen > len(query) {
				return nil
			}
			offset += labelLen
		}
		if offset+4 > len(query) {
			return nil
		}
		queryType = binary.BigEndian.Uint16(query[offset : offset+2])
		offset += 4
	}
	if questionCount == 0 {
		return nil
	}

	answerCount := uint16(0)
	answer := []byte(nil)
	if queryType == 1 {
		answerCount = 1
		answer = []byte{
			0xc0, 0x0c, // 压缩指针指向问题中的域名
			0x00, 0x01, // A
			0x00, 0x01, // IN
			0x00, 0x00, 0x00, 0x3c, // TTL 60 秒
			0x00, 0x04, // IPv4 地址长度
			192, 0, 2, 123,
		}
	}

	response := make([]byte, offset, offset+len(answer))
	copy(response, query[:offset])
	response[2] = 0x81 // QR=1, RD=1
	response[3] = 0x80 // RA=1, NOERROR
	binary.BigEndian.PutUint16(response[6:8], answerCount)
	binary.BigEndian.PutUint16(response[8:10], 0)
	binary.BigEndian.PutUint16(response[10:12], 0)
	return append(response, answer...)
}

func startTCPEchoResponder(t *testing.T, port int) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("启动同端口 TCP 回显服务失败: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(conn)
		}
	}()
	return listener
}

func startNTPUDPResponder(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 48 {
				continue
			}
			response := make([]byte, 48)
			response[0] = (4 << 3) | 4 // NTPv4 server response
			response[1] = 1            // primary reference
			copy(response[24:32], buf[40:48])
			now := time.Now()
			binary.BigEndian.PutUint32(response[40:44], uint32(now.Unix()+2208988800))
			binary.BigEndian.PutUint32(response[44:48], uint32((uint64(now.Nanosecond())<<32)/1e9))
			_, _ = conn.WriteToUDP(response, remote)
		}
	}()
	return conn
}

func startSyslogUDPResponder(t *testing.T) (*net.UDPConn, <-chan string) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	messages := make(chan string, 4)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case messages <- string(buf[:n]):
			default:
			}
		}
	}()
	return conn, messages
}

func TestStandardUDPServicesThroughTunnel(t *testing.T) {
	dnsService := startDNSUDPResponder(t)
	_ = startTCPEchoResponder(t, dnsService.LocalAddr().(*net.UDPAddr).Port)
	ntpService := startNTPUDPResponder(t)
	syslogService, syslogMessages := startSyslogUDPResponder(t)

	dnsRemote := freeUDPRemotePort(t)
	ntpRemote := freeUDPRemotePort(t)
	syslogRemote := freeUDPRemotePort(t)
	for ntpRemote == dnsRemote {
		ntpRemote = freeUDPRemotePort(t)
	}
	for syslogRemote == dnsRemote || syslogRemote == ntpRemote {
		syslogRemote = freeUDPRemotePort(t)
	}

	bindPort := freePort(t)
	token := "udp-services-integration-token"
	allowPorts := fmt.Sprintf("%d,%d,%d", dnsRemote, ntpRemote, syslogRemote)
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
		AllowPorts: allowPorts,
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	t.Cleanup(srv.Close)
	waitListen(t, bindPort)

	proxies := []*msg.ProxyConf{
		{Name: "dns-udp", AppProtocol: "dns-udp", Type: "udp", LocalIP: "127.0.0.2", LocalPort: dnsService.LocalAddr().(*net.UDPAddr).Port, RemotePort: dnsRemote, Enabled: true},
		{Name: "dns-tcp", AppProtocol: "dns-tcp", Type: "tcp", LocalIP: "127.0.0.2", LocalPort: dnsService.LocalAddr().(*net.UDPAddr).Port, RemotePort: dnsRemote, Enabled: true},
		{Name: "ntp", AppProtocol: "ntp", Type: "udp", LocalIP: "127.0.0.2", LocalPort: ntpService.LocalAddr().(*net.UDPAddr).Port, RemotePort: ntpRemote, Enabled: true},
		{Name: "syslog-udp", AppProtocol: "syslog-udp", Type: "udp", LocalIP: "127.0.0.2", LocalPort: syslogService.LocalAddr().(*net.UDPAddr).Port, RemotePort: syslogRemote, Enabled: true},
	}
	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error", Proxies: proxies,
	})
	cli := client.New(cliStore)
	go cli.Run()
	t.Cleanup(cli.Close)
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	for _, proxy := range proxies {
		waitProxyOnline(t, cli, proxy.Name, 10*time.Second)
	}

	t.Run("DNS TCP and UDP share the same numeric port", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsRemote)), 3*time.Second)
		if err != nil {
			t.Fatalf("TCP 53 隧道无法与 UDP 53 共用端口号: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		want := []byte("dns-tcp-53")
		if _, err := conn.Write(want); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("TCP 53 回显失败: got=%q err=%v", got, err)
		}
	})

	t.Run("DNS resolver query", func(t *testing.T) {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(
					ctx, "udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsRemote)))
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ips, err := resolver.LookupHost(ctx, "tunnel.test")
		if err != nil {
			t.Fatalf("标准库 DNS resolver 查询失败: %v", err)
		}
		found := false
		for _, ip := range ips {
			if ip == "192.0.2.123" {
				found = true
			}
		}
		if !found {
			t.Fatalf("DNS 查询结果不正确: %v", ips)
		}
	})

	t.Run("NTP request and response", func(t *testing.T) {
		conn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ntpRemote)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		request := make([]byte, 48)
		request[0] = (4 << 3) | 3 // NTPv4 client request
		if _, err := conn.Write(request); err != nil {
			t.Fatal(err)
		}
		response := make([]byte, 128)
		n, err := conn.Read(response)
		if err != nil {
			t.Fatalf("读取 NTP 响应失败: %v", err)
		}
		if n != 48 || response[1] != 1 || response[0]&0x07 != 4 {
			t.Fatalf("NTP 响应格式错误: len=%d mode=%d stratum=%d", n, response[0]&0x07, response[1])
		}
		if bytes.Equal(response[40:48], make([]byte, 8)) {
			t.Fatal("NTP 服务端没有返回 transmit timestamp")
		}
	})

	t.Run("RFC5424 Syslog message", func(t *testing.T) {
		conn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(syslogRemote)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		message := "<14>1 2026-11-04T01:00:00Z tunnel-test tunnel - - - UDP tunnel syslog integration"
		if _, err := conn.Write([]byte(message)); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-syslogMessages:
			if got != message {
				t.Fatalf("Syslog 数据报内容不一致: got=%q want=%q", got, message)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Syslog 服务端未收到 RFC5424 数据报")
		}
	})
}

func freeTCPPortIPv6(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("当前环境不支持 IPv6 loopback: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

func freeUDPRemotePortIPv6(t *testing.T) int {
	t.Helper()
	for attempt := 0; attempt < 50; attempt++ {
		tcp4, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		port := tcp4.Addr().(*net.TCPAddr).Port
		tcp6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
		if err != nil {
			_ = tcp4.Close()
			continue
		}
		udp6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: port})
		_ = tcp4.Close()
		_ = tcp6.Close()
		if err != nil {
			continue
		}
		_ = udp6.Close()
		return port
	}
	t.Fatal("无法申请 IPv6 UDP 隧道远端端口")
	return 0
}

func waitListenIPv6(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	address := net.JoinHostPort("::1", strconv.Itoa(port))
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp6", address, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("等待 IPv6 服务端监听 %s 超时", address)
}

func TestIPv6UDPTunnelEndToEnd(t *testing.T) {
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("当前环境不支持 IPv6 UDP loopback: %v", err)
	}
	_ = probe.Close()

	inner, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("当前环境不支持 IPv6 UDP 服务: %v", err)
	}
	defer inner.Close()
	localPort := inner.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, msg.MaxDatagramPayload)
		for {
			n, remote, err := inner.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = inner.WriteTo(buf[:n], remote)
		}
	}()

	remotePort := freeUDPRemotePortIPv6(t)
	bindPort := freeTCPPortIPv6(t)
	token := "ipv6-udp-integration-token"
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "::1", BindPort: bindPort,
		DashboardAddr: "127.0.0.1", DashboardPort: freePort(t),
		DashboardUser: "admin", DashboardPwd: "admin",
		Token: token, LogLevel: "error",
		AllowPorts: strconv.Itoa(remotePort),
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	t.Cleanup(srv.Close)
	waitListenIPv6(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "::1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error",
		Proxies: []*msg.ProxyConf{{
			Name: "ipv6-udp", AppProtocol: "dns-udp", Type: "udp",
			LocalIP: "::1", LocalPort: localPort,
			RemotePort: remotePort, Enabled: true,
		}},
	})
	cli := client.New(cliStore)
	go cli.Run()
	t.Cleanup(cli.Close)
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "ipv6-udp", 10*time.Second)

	conn, err := net.Dial("udp6", net.JoinHostPort("::1", strconv.Itoa(remotePort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	packets := [][]byte{
		[]byte("ipv6-first"),
		[]byte("ipv6-second-different-length"),
	}
	for i, want := range packets {
		if _, err := conn.Write(want); err != nil {
			t.Fatalf("发送 IPv6 UDP 数据报 %d 失败: %v", i, err)
		}
		got := make([]byte, msg.MaxDatagramPayload)
		n, err := conn.Read(got)
		if err != nil {
			t.Fatalf("读取 IPv6 UDP 回包 %d 失败: %v", i, err)
		}
		if !bytes.Equal(got[:n], want) {
			t.Fatalf("IPv6 UDP 数据报 %d 不一致: got=%q want=%q", i, got[:n], want)
		}
	}
}
