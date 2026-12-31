package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func proxyHTTPPipe(t *testing.T, cfg Config) (net.Conn, *bufio.Reader, context.CancelFunc) {
	t.Helper()
	cfg.ListenAddr = "127.0.0.1:0"
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, local := net.Pipe()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.handleConn(ctx, local) }()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("代理会话未退出")
		}
	})
	return client, bufio.NewReader(client), cancel
}

func sendHTTP(t *testing.T, c net.Conn, reader *bufio.Reader, msg string, code int) (http.Header, string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	method, _, _ := strings.Cut(msg, " ")
	res, err := http.ReadResponse(reader, &http.Request{Method: method})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != code {
		t.Fatalf("HTTP %d, 预期 %d: %s %v", res.StatusCode, code, data, err)
	}
	return res.Header, string(data)
}

func TestHTTPForwardProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, key := range []string{"Proxy-Authorization", "Proxy-Connection", "X-Hop", "X-Forwarded-For"} {
			if r.Header.Get(key) != "" {
				t.Errorf("上游收到代理头 %s", key)
			}
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Connection", "X-Hop")
		w.Header().Set("X-Hop", "hidden")
		w.Header().Set("Proxy-Authenticate", "hidden")
		w.Header().Set("Location", "http://redirect.invalid/")
		w.WriteHeader(http.StatusFound)
		_, _ = fmt.Fprintf(w, "%s %s %s %s %s", r.Method, r.Host, r.RequestURI, r.Header.Get("Authorization"), data)
	}))
	defer origin.Close()
	dials := make(chan string, 4)
	c, reader, _ := proxyHTTPPipe(t, Config{
		Credentials: &Credentials{Username: "u", Password: "p"},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials <- network + " " + addr
			return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
		},
	})
	headers := " HTTP/1.1\r\nHost: wrong.invalid\r\nProxy-Authorization: Basic dTpw\r\nProxy-Connection: keep-alive\r\nConnection: X-Hop\r\nX-Hop: hidden\r\nX-Forwarded-For: hidden\r\nAuthorization: Bearer origin\r\n"
	out, body := sendHTTP(t, c, reader, "POST http://first.invalid/a%2Fb?x=1&x=2"+headers+"Content-Length: 4\r\n\r\ntest", 302)
	if out.Get("X-Hop") != "" || out.Get("Proxy-Authenticate") != "" || out.Get("Location") != "http://redirect.invalid/" || body != "POST first.invalid /a%2Fb?x=1&x=2 Bearer origin test" {
		t.Fatal(out, body)
	}
	_, body = sendHTTP(t, c, reader, "GET http://second.invalid:8080/res"+headers+"\r\n", 302)
	if body != "GET second.invalid:8080 /res Bearer origin " {
		t.Fatal(body)
	}
	out, _ = sendHTTP(t, c, reader, "GET http://first.invalid/ HTTP/1.1\r\nHost: first.invalid\r\n\r\n", 407)
	if out.Get("Proxy-Authenticate") == "" || len(dials) != 2 || <-dials != "tcp first.invalid:80" || <-dials != "tcp second.invalid:8080" {
		t.Fatal("未按目标拨号或未对后续请求重新鉴权")
	}
}

func TestHTTPProxyInvalidTargets(t *testing.T) {
	cfg := Config{DialContext: func(context.Context, string, string) (net.Conn, error) {
		t.Error("不应向无效目标发起连接")
		return nil, errors.New("无效目标")
	}}
	// 协议层拒绝畸形 URL 时可以立即断开连接。
	for _, msg := range []string{"GET /relative", "GET https://host.invalid/", "GET http://name:password@host.invalid/", "GET http://host.invalid:65536/", "GET http://[bad]/", "CONNECT host.invalid", "CONNECT host.invalid:0", "CONNECT host.invalid:443/path"} {
		t.Run(msg, func(t *testing.T) {
			c, reader, _ := proxyHTTPPipe(t, cfg)
			sendHTTP(t, c, reader, msg+" HTTP/1.1\r\nHost: host.invalid\r\n\r\n", 400)
		})
	}
}

func TestHTTPProxyRejectsUnrequestedUpgradeAndOriginProxyAuth(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/upgrade" {
			w.WriteHeader(http.StatusSwitchingProtocols)
			return
		}
		w.Header().Set("Proxy-Authenticate", "Basic realm=\"origin\"")
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer origin.Close()
	c, reader, _ := proxyHTTPPipe(t, Config{})
	for _, path := range []string{"/upgrade", "/proxy-auth"} {
		out, _ := sendHTTP(t, c, reader, "GET "+origin.URL+path+" HTTP/1.1\r\nHost: test\r\n\r\n", 502)
		if out.Get("Proxy-Authenticate") != "" {
			t.Fatal("源站鉴权头泄漏给代理客户端")
		}
	}
}

func TestHTTPProxyCancellation(t *testing.T) {
	for _, mode := range []string{"idle", "cancel", "dial-timeout"} {
		t.Run(mode, func(t *testing.T) {
			started := make(chan struct{})
			stopped := make(chan struct{})
			cfg := Config{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				close(started)
				<-ctx.Done()
				close(stopped)
				return nil, ctx.Err()
			}}
			if mode == "idle" {
				cfg.IdleTimeout = 500 * time.Millisecond
			}
			if mode == "dial-timeout" {
				cfg.DialTimeout = 200 * time.Millisecond
			}
			c, reader, cancel := proxyHTTPPipe(t, cfg)
			req := "GET http://host.invalid/ HTTP/1.1\r\nHost: host.invalid\r\n\r\n"
			if mode == "dial-timeout" {
				sendHTTP(t, c, reader, req, 502)
			} else {
				if _, err := io.WriteString(c, req); err != nil {
					t.Fatal(err)
				}
				select {
				case <-started:
				case <-time.After(2 * time.Second):
					t.Fatal("未触发拨号")
				}
				if mode == "cancel" {
					cancel()
				}
			}
			select {
			case <-stopped:
			case <-time.After(2 * time.Second):
				t.Fatal("未取消上游拨号")
			}
		})
	}
}

func TestHTTPConnectBufferedData(t *testing.T) {
	echo, stop := startEcho(t)
	defer stop()
	c, reader, _ := proxyHTTPPipe(t, Config{})
	if _, err := io.WriteString(c, "CONNECT "+echo+" HTTP/1.1\r\nHost: "+echo+"\r\n\r\npayload"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatal(resp, err)
	}
	data := make([]byte, 7)
	if _, err = io.ReadFull(reader, data); err != nil || string(data) != "payload" {
		t.Fatal(string(data), err)
	}
}
