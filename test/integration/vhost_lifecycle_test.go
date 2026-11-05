package integration

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

func TestVHostReloadClosesActiveHTTPAndHTTPSVisitors(t *testing.T) {
	for _, proxyType := range []string{"http", "https"} {
		t.Run(proxyType, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			localHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "hello")
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				close(started)
				select {
				case <-release:
				case <-r.Context().Done():
				}
			})

			var localServer *httptest.Server
			if proxyType == "https" {
				localServer = httptest.NewTLSServer(localHandler)
			} else {
				localServer = httptest.NewServer(localHandler)
			}
			defer localServer.Close()
			defer close(release)

			_, localPortText, err := net.SplitHostPort(strings.TrimPrefix(localServer.URL, "http://"))
			if proxyType == "https" {
				_, localPortText, err = net.SplitHostPort(strings.TrimPrefix(localServer.URL, "https://"))
			}
			if err != nil {
				t.Fatal(err)
			}
			localPort, err := strconv.Atoi(localPortText)
			if err != nil {
				t.Fatal(err)
			}

			bindPort := freePort(t)
			vhostPort := freePort(t)
			for vhostPort == bindPort {
				vhostPort = freePort(t)
			}
			token := "vhost-reload-integration-token"
			serverCfg := config.ServerConfig{
				BindAddr: "127.0.0.1", BindPort: bindPort,
				DashboardPort: freePort(t), DashboardUser: "admin",
				DashboardPwd: "admin", Token: token, LogLevel: "error",
				SubDomainHost: "tunnel.test", VhostBindAddr: "127.0.0.1",
			}
			if proxyType == "https" {
				serverCfg.VhostHTTPSPort = vhostPort
			} else {
				serverCfg.VhostHTTPPort = vhostPort
			}
			srv := server.New(newSrvStore(t, serverCfg))
			go func() { _ = srv.Run() }()
			defer srv.Close()
			waitListen(t, bindPort)
			waitListen(t, vhostPort)

			cliStore := newCliStore(t, config.ClientConfig{
				ServerAddr: "127.0.0.1", ServerPort: bindPort, Token: token,
				DashboardPort: freePort(t), DashboardUser: "admin",
				DashboardPwd: "admin", LogLevel: "error",
				Proxies: []*msg.ProxyConf{{
					Name: "vhost-reload", Type: proxyType,
					CustomDomain: "app.tunnel.test",
					LocalIP:      "127.0.0.1", LocalPort: localPort, Enabled: true,
				}},
			})
			cli := client.New(cliStore)
			go cli.Run()
			defer cli.Close()
			waitStatus(t, cli, client.StatusOnline, 10*time.Second)
			waitProxyOnline(t, cli, "vhost-reload", 10*time.Second)

			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(vhostPort))
			var visitor net.Conn
			if proxyType == "https" {
				visitor, err = tls.Dial("tcp", address, &tls.Config{
					ServerName: "app.tunnel.test", InsecureSkipVerify: true,
				})
			} else {
				visitor, err = net.DialTimeout("tcp", address, 5*time.Second)
			}
			if err != nil {
				t.Fatalf("连接 %s vhost 入口失败: %v", proxyType, err)
			}
			defer visitor.Close()
			_ = visitor.SetDeadline(time.Now().Add(8 * time.Second))

			request := fmt.Sprintf("GET /hold HTTP/1.1\r\nHost: app.tunnel.test\r\nConnection: keep-alive\r\n\r\n")
			if _, err := io.WriteString(visitor, request); err != nil {
				t.Fatalf("发送 %s 请求失败: %v", proxyType, err)
			}
			response, err := http.ReadResponse(bufio.NewReader(visitor), &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatalf("读取 %s 响应失败: %v", proxyType, err)
			}
			if response.StatusCode != http.StatusOK {
				t.Fatalf("%s 响应状态错误: %s", proxyType, response.Status)
			}
			prefix := make([]byte, len("hello"))
			if _, err := io.ReadFull(response.Body, prefix); err != nil || string(prefix) != "hello" {
				t.Fatalf("%s 响应正文未到达: body=%q err=%v", proxyType, prefix, err)
			}
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatalf("%s 内网服务没有进入活动响应状态", proxyType)
			}

			cli.Reload()
			_ = visitor.SetReadDeadline(time.Now().Add(2 * time.Second))
			remaining := make([]byte, 1)
			if n, err := response.Body.Read(remaining); err == nil {
				t.Fatalf("Reload 后 %s 活动响应连接仍可读取 %d 字节", proxyType, n)
			} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				t.Fatalf("Reload 后 %s 活动访客连接未及时关闭: %v", proxyType, err)
			}

			waitStatus(t, cli, client.StatusOnline, 10*time.Second)
			waitProxyOnline(t, cli, "vhost-reload", 10*time.Second)
		})
	}
}
