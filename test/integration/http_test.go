package integration

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

// httpVHostFixture 起一套「服务端 + 客户端 + 内网 HTTP 服务」，返回 vhost 端口。
// innerPort 传 0 时自建内网服务，按路径返回两种典型响应形态：
//
//	/ok       带 Content-Length 的正常响应
//	/halfclose HTTP/1.0 风格，无 Content-Length，靠关闭连接标识响应结束
//
// 传非 0 时直接用该端口作为内网目标（用于测「目标不可达」）。
func httpVHostFixture(t *testing.T, innerPort int) int {
	t.Helper()

	if innerPort == 0 {
		innerPort = startInnerHTTPService(t)
	}

	bindPort := freePort(t)
	vhostPort := freePort(t)

	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr:      "127.0.0.1",
		BindPort:      bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
		SubDomainHost: "test.local",
		VhostHTTPPort: vhostPort,
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	t.Cleanup(srv.Close)
	waitListen(t, bindPort)
	waitListen(t, vhostPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    bindPort,
		DashboardPort: freePort(t),
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "error",
		Proxies: []*msg.ProxyConf{
			{Name: "web", Type: "http", LocalIP: "127.0.0.1", LocalPort: innerPort, SubDomain: "app", Enabled: true},
		},
	})
	cli := client.New(cliStore)
	go cli.Run()
	t.Cleanup(cli.Close)

	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "web", 10*time.Second)
	if statuses := cli.ProxyStatuses(); len(statuses) != 1 || statuses[0].Domain != "app.test.local" {
		t.Fatalf("客户端未收到完整访问域名: %+v", statuses)
	}
	return vhostPort
}

// startInnerHTTPService 起一个内网 HTTP 服务，按路径返回两种典型响应形态：
//
//	/ok       带 Content-Length 的正常响应
//	/halfclose HTTP/1.0 风格，无 Content-Length，靠关闭连接标识响应结束
func startInnerHTTPService(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动内网服务失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				// 读掉请求行与头部
				path := "/"
				if line, err := br.ReadString('\n'); err == nil {
					if f := strings.Fields(line); len(f) >= 2 {
						path = f[1]
					}
				}
				for {
					line, err := br.ReadString('\n')
					if err != nil || strings.TrimRight(line, "\r\n") == "" {
						break
					}
				}

				switch path {
				case "/halfclose":
					// HTTP/1.0 风格：不写 Content-Length，写完即关闭表示响应结束
					_, _ = io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\nhalf-close-body")
				default:
					body := "inner-ok " + path
					_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// rawVHostRequest 用裸 TCP 向 vhost 端口发一次请求，读到 EOF 为止。
// 刻意不用 http.Client：它会复用 keep-alive 连接，把「未注册域名」这类用例
// 串到前一个请求的连接上，测出来的结果是假的。
func rawVHostRequest(t *testing.T, vhostPort int, host, path string, timeout time.Duration) (string, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(vhostPort)), 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host)
	if _, err := io.WriteString(conn, req); err != nil {
		return "", err
	}
	b, err := io.ReadAll(conn)
	return string(b), err
}

// TestHTTPVHostEndToEnd 验证 HTTP 域名路由的完整链路：
// 访客 -> 服务端 vhostHttpPort（按 Host 头选路）-> 工作连接 -> 客户端 -> 内网服务。
func TestHTTPVHostEndToEnd(t *testing.T) {
	vhostPort := httpVHostFixture(t, 0)

	got, err := rawVHostRequest(t, vhostPort, "app.test.local", "/ok", 8*time.Second)
	if err != nil {
		t.Fatalf("HTTP 域名路由请求失败（读响应挂起？）: %v\n已收到: %q", err, got)
	}
	if !strings.Contains(got, "200") || !strings.Contains(got, "inner-ok /ok") {
		t.Fatalf("响应异常: %q", got)
	}
	t.Logf("HTTP 域名路由穿透成功: %q", got)

	// 未注册的域名应立刻 404，而不是挂起
	got, err = rawVHostRequest(t, vhostPort, "nope.test.local", "/", 8*time.Second)
	if err != nil {
		t.Fatalf("未注册域名请求失败（读响应挂起？）: %v\n已收到: %q", err, got)
	}
	if !strings.Contains(got, "404") {
		t.Fatalf("未注册域名应返回 404，实际: %q", got)
	}
	t.Log("未注册域名返回 404")
}

// TestHTTPVHostHalfClose 内网服务靠「关闭连接」标识响应结束（HTTP/1.0 风格，
// 无 Content-Length）时，服务端必须把半关闭透传给访客，
// 否则访客读到响应体后一直等结束信号 —— 表现为域名访问一直挂起。
func TestHTTPVHostHalfClose(t *testing.T) {
	vhostPort := httpVHostFixture(t, 0)

	got, err := rawVHostRequest(t, vhostPort, "app.test.local", "/halfclose", 6*time.Second)
	if err != nil {
		t.Fatalf("访客未收到响应结束信号（连接挂起）: %v\n已收到: %q", err, got)
	}
	if !strings.Contains(got, "half-close-body") {
		t.Fatalf("响应内容不完整: %q", got)
	}
	t.Logf("半关闭已透传，访客正常读到响应结束: %q", got)
}

var _ = http.StatusOK

// TestHTTPVHostTargetDown 内网目标没起来时，访客必须快速收到失败，
// 而不是一直挂着等响应 —— 这正是「域名访问一直等待结果输出」的现场。
func TestHTTPVHostTargetDown(t *testing.T) {
	vhostPort := httpVHostFixture(t, freePort(t)) // 指向一个没人监听的端口

	start := time.Now()
	got, err := rawVHostRequest(t, vhostPort, "app.test.local", "/", 6*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("内网目标不可达时访客被挂住 %s（应快速断开）: %v\n已收到: %q", elapsed, err, got)
	}
	if got != "" {
		t.Fatalf("内网目标不可达时应无响应体，实际: %q", got)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("断开耗时 %s 过长，应接近立即", elapsed)
	}
	t.Logf("内网目标不可达，访客 %s 内收到连接关闭（不再无限挂起）", elapsed.Round(time.Millisecond))
}
