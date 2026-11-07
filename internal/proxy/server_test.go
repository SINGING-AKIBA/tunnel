package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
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
