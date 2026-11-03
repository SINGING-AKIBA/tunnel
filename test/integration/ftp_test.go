package integration

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

func freeLoopbackPairPort(t *testing.T) int {
	t.Helper()
	for attempt := 0; attempt < 20; attempt++ {
		local, err := net.Listen("tcp", "127.0.0.2:0")
		if err != nil {
			t.Fatalf("申请内网端口失败: %v", err)
		}
		port := local.Addr().(*net.TCPAddr).Port
		_ = local.Close()
		remote, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			_ = remote.Close()
			return port
		}
	}
	t.Fatal("无法找到同时可用于 127.0.0.1 和 127.0.0.2 的 TCP 端口")
	return 0
}

func TestFTPPassiveModeTunnel(t *testing.T) {
	controlPort := freeLoopbackPairPort(t)
	passivePort := freeLoopbackPairPort(t)
	for passivePort == controlPort {
		passivePort = freeLoopbackPairPort(t)
	}

	controlListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(controlPort)))
	if err != nil {
		t.Fatalf("启动 FTP 控制服务失败: %v", err)
	}
	defer controlListener.Close()
	passiveListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(passivePort)))
	if err != nil {
		t.Fatalf("启动 FTP 被动数据服务失败: %v", err)
	}
	defer passiveListener.Close()

	go func() {
		conn, err := controlListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = fmt.Fprint(conn, "220 test FTP ready\r\n")
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			switch strings.ToUpper(strings.TrimSpace(line)) {
			case "USER TEST":
				_, _ = fmt.Fprint(conn, "331 password required\r\n")
			case "PASS TEST":
				_, _ = fmt.Fprint(conn, "230 logged in\r\n")
			case "PASV":
				_, _ = fmt.Fprintf(conn, "227 Entering Passive Mode (127,0,0,1,%d,%d)\r\n", passivePort/256, passivePort%256)
			case "LIST":
				_, _ = fmt.Fprint(conn, "150 opening data connection\r\n")
				dataConn, err := passiveListener.Accept()
				if err != nil {
					_, _ = fmt.Fprint(conn, "425 data connection failed\r\n")
					return
				}
				_, _ = io.WriteString(dataConn, "-rw-r--r-- 1 test test 12 file.txt\r\n")
				_ = dataConn.Close()
				_, _ = fmt.Fprint(conn, "226 transfer complete\r\n")
			case "QUIT":
				_, _ = fmt.Fprint(conn, "221 goodbye\r\n")
				return
			default:
				_, _ = fmt.Fprint(conn, "200 ok\r\n")
			}
		}
	}()

	bindPort := freePort(t)
	token := "ftp-integration-token"
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
		AllowPorts: fmt.Sprintf("%d,%d", controlPort, passivePort),
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bindPort)

	proxies, err := clientBuildFTPProxiesForTest("ftp", controlPort, passivePort)
	if err != nil {
		t.Fatal(err)
	}
	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error", Proxies: proxies,
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "ftp", 10*time.Second)
	waitProxyOnline(t, cli, fmt.Sprintf("ftp-pasv-%d", passivePort), 10*time.Second)

	controlAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(controlPort))
	ftpConn, err := net.DialTimeout("tcp", controlAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("连接 FTP 控制隧道失败: %v", err)
	}
	defer ftpConn.Close()
	_ = ftpConn.SetDeadline(time.Now().Add(8 * time.Second))
	reader := bufio.NewReader(ftpConn)
	readResponse := func(wantPrefix string) string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("读取 FTP 响应失败: %v", err)
		}
		if !strings.HasPrefix(line, wantPrefix) {
			t.Fatalf("FTP 响应错误: 期望前缀 %q，得到 %q", wantPrefix, line)
		}
		return strings.TrimSpace(line)
	}
	command := func(value, response string) string {
		t.Helper()
		if _, err := fmt.Fprintf(ftpConn, "%s\r\n", value); err != nil {
			t.Fatalf("发送 FTP 命令 %s 失败: %v", value, err)
		}
		return readResponse(response)
	}

	readResponse("220")
	command("USER test", "331")
	command("PASS test", "230")
	pasv := command("PASV", "227")
	start := strings.Index(pasv, "(")
	end := strings.Index(pasv, ")")
	if start < 0 || end <= start {
		t.Fatalf("PASV 响应格式错误: %s", pasv)
	}
	parts := strings.Split(pasv[start+1:end], ",")
	if len(parts) != 6 {
		t.Fatalf("PASV 地址字段数量错误: %s", pasv)
	}
	octets := strings.Join(parts[:4], ".")
	p1, _ := strconv.Atoi(parts[4])
	p2, _ := strconv.Atoi(parts[5])
	dataPort := p1*256 + p2
	if dataPort != passivePort {
		t.Fatalf("PASV 公布端口错误: got=%d want=%d", dataPort, passivePort)
	}
	dataConn, err := net.DialTimeout("tcp", net.JoinHostPort(octets, strconv.Itoa(dataPort)), 5*time.Second)
	if err != nil {
		t.Fatalf("连接 FTP 被动数据隧道失败: %v", err)
	}
	_ = dataConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprint(ftpConn, "LIST\r\n"); err != nil {
		t.Fatal(err)
	}
	readResponse("150")
	listing, err := io.ReadAll(dataConn)
	_ = dataConn.Close()
	if err != nil {
		t.Fatalf("读取 FTP 列表失败: %v", err)
	}
	if !strings.Contains(string(listing), "file.txt") {
		t.Fatalf("FTP 列表内容错误: %q", listing)
	}
	readResponse("226")
	command("QUIT", "221")
}

// clientBuildFTPProxiesForTest 复用客户端 FTP 端口组生成逻辑。
func clientBuildFTPProxiesForTest(name string, controlPort, passivePort int) ([]*msg.ProxyConf, error) {
	return []*msg.ProxyConf{
		{
			Name: name, Group: name, AppProtocol: "ftp-control",
			Type: "tcp", LocalIP: "127.0.0.2", LocalPort: controlPort,
			RemotePort: controlPort, PassivePortStart: passivePort,
			PassivePortEnd: passivePort, Enabled: true,
		},
		{
			Name:  fmt.Sprintf("%s-pasv-%d", name, passivePort),
			Group: name, AppProtocol: "ftp-passive",
			Type: "tcp", LocalIP: "127.0.0.2", LocalPort: passivePort,
			RemotePort: passivePort, Enabled: true,
		},
	}, nil
}
