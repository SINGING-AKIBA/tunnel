package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func startProxyTest(t *testing.T, credentials *Credentials) (addr string, stop func()) {
	t.Helper()
	proxy, err := NewServer(Config{
		ListenAddr:     "127.0.0.1:0",
		Credentials:    credentials,
		MaxConnections: 8,
		DialTimeout:    time.Second,
		IdleTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", proxy.cfg.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = proxy.Serve(ctx, ln) }()
	return ln.Addr().String(), func() { cancel(); _ = ln.Close() }
}

func startEcho(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestSOCKS5Connect(t *testing.T) {
	echo, stopEcho := startEcho(t)
	defer stopEcho()
	proxyAddr, stopProxy := startProxyTest(t, nil)
	defer stopProxy()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{5, 1, 0})
	method := make([]byte, 2)
	if _, err := io.ReadFull(c, method); err != nil {
		t.Fatal(err)
	}
	if string(method) != string([]byte{5, 0}) {
		t.Fatalf("method %v", method)
	}
	host, port, _ := net.SplitHostPort(echo)
	ip := net.ParseIP(host).To4()
	p := uint16(0)
	_, _ = fmt.Sscanf(port, "%d", &p)
	request := []byte{5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(p >> 8), byte(p)}
	_, _ = c.Write(request)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0 {
		t.Fatalf("reply %d", reply[1])
	}
	_, _ = c.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("echo %q %v", buf, err)
	}
}

func TestHTTPConnectAuthentication(t *testing.T) {
	echo, stopEcho := startEcho(t)
	defer stopEcho()
	proxyAddr, stopProxy := startProxyTest(t, &Credentials{Username: "u", Password: "p"})
	defer stopProxy()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "CONNECT "+echo+" HTTP/1.1\r\nHost: "+echo+"\r\n\r\n")
	status, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(status, "407") {
		t.Fatalf("status %q", status)
	}
}

// 内存管道不启动监听器，直接进入相同的连接处理流程。
func (s *Server) handle(conn net.Conn) {
	s.handleConn(context.Background(), conn)
}

func TestProxyIdleTimeout(t *testing.T) {
	for _, mode := range []string{"duplex", "download", "upload"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			local, client := net.Pipe()
			upstream, remote := net.Pipe()
			defer client.Close()
			defer remote.Close()
			const idle = 500 * time.Millisecond
			s, err := NewServer(Config{
				ListenAddr: "127.0.0.1:0", IdleTimeout: idle,
				DialContext: func(context.Context, string, string) (net.Conn, error) { return upstream, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.handle(local)
			}()
			deadline := time.Now().Add(5 * time.Second)
			_ = client.SetDeadline(deadline)
			_ = remote.SetDeadline(deadline)
			if _, err := io.WriteString(client, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(client)
			resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT failed: %v", err)
			}
			send := func(dst io.Writer, src io.Reader) {
				t.Helper()
				if _, err := dst.Write([]byte{'x'}); err != nil {
					t.Fatal(err)
				}
				var data [1]byte
				if _, err := io.ReadFull(src, data[:]); err != nil || data[0] != 'x' {
					t.Fatalf("active %s stopped: %q %v", mode, data, err)
				}
			}
			// 活跃时间超过空闲阈值，单向下载和上传也要保留反向通道。
			for i := 0; i < 11; i++ {
				if mode != "download" {
					send(client, remote)
				}
				if mode != "upload" {
					send(remote, br)
				}
				time.Sleep(idle / 8)
			}
			send(client, remote)
			send(remote, br)
			select {
			case <-done:
			case <-time.After(3 * idle):
				t.Fatal("idle tunnel did not close")
			}
		})
	}
}

func TestSOCKS5ForwardsBufferedPayload(t *testing.T) {
	local, client := net.Pipe()
	upstream, remote := net.Pipe()
	defer client.Close()
	defer remote.Close()
	s, err := NewServer(Config{
		ListenAddr:  "127.0.0.1:0",
		DialContext: func(context.Context, string, string) (net.Conn, error) { return upstream, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	go s.handle(local)
	deadline := time.Now().Add(3 * time.Second)
	_ = client.SetDeadline(deadline)
	_ = remote.SetDeadline(deadline)
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:2]); err != nil || reply[1] != 0 {
		t.Fatalf("method: %v %v", reply[:2], err)
	}
	// 同一包中发送 CONNECT 和首字节。
	if _, err := client.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 1, 187, 'x'}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply[1] != 0 {
		t.Fatalf("reply: %v %v", reply, err)
	}
	if _, err := io.ReadFull(remote, reply[:1]); err != nil || reply[0] != 'x' {
		t.Fatalf("missing buffered payload: %q %v", reply[:1], err)
	}
}

func TestServeCancellationClosesActiveTunnel(t *testing.T) {
	echo, closeEcho := startEcho(t)
	defer closeEcho()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	server, err := NewServer(Config{ListenAddr: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, ln) }()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echo, echo); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(client)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop")
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("expected EOF on canceled tunnel, got %v", err)
	}
}
