package server

import (
	"bufio"
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

// TestExtractSNINoPanic 覆盖公网可达的 TLS ClientHello 解析：
// 畸形记录不能让服务端 panic（原来一条 49 字节的探针就能打死整个进程）。
func TestExtractSNINoPanic(t *testing.T) {
	// 声称 extensionsLen=0xFFFF，但记录里一个扩展字节都没有
	probe := make([]byte, 44)
	probe[0] = 0x01 // ClientHello
	probe[38] = 0   // Session ID 长度
	probe[39], probe[40] = 0, 0
	probe[41] = 0 // Compression 长度
	probe[42], probe[43] = 0xFF, 0xFF
	raw := append([]byte{0x16, 0x03, 0x01, 0x00, 0x2C}, probe...)

	cases := map[string][]byte{
		"空":             nil,
		"只有记录头":         {0x16, 0x03, 0x01, 0x00, 0x00},
		"非 ClientHello": {0x16, 0x03, 0x01, 0x00, 0x01, 0x02},
		"扩展长度越界":        probe[:0:0], // 占位，下面覆盖
		"截断到一半":         raw[:30],
		"扩展长度虚报":        raw,
	}
	cases["扩展长度越界"] = raw

	for name, in := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s: extractSNI panic: %v", name, r)
				}
			}()
			_ = extractSNI(in)
		}()
	}
}

// TestExtractSNICannotReadBeyondDeclaredExtension 拒绝伪造的 SNI：扩展长度为零时
// 后面的字节即使长得像合法 SNI，也不能跨越该扩展的声明边界读取。
func TestExtractSNICannotReadBeyondDeclaredExtension(t *testing.T) {
	const host = "tunnel.example.test"
	sniList := append([]byte{0, 0, byte(len(host))}, []byte(host)...)
	sniPayload := append([]byte{0, byte(len(sniList))}, sniList...)

	for _, tc := range []struct {
		name   string
		extLen int
		want   string
	}{
		{name: "合法 SNI", extLen: len(sniPayload), want: host},
		{name: "扩展长度为零", extLen: 0, want: ""},
		{name: "扩展只容纳列表头", extLen: 2, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extension := []byte{0, 0, byte(tc.extLen >> 8), byte(tc.extLen)}
			extension = append(extension, sniPayload...)

			hello := make([]byte, 44)
			hello[0] = 0x01 // TLS ClientHello
			// 38: Session ID 长度；39-40: Cipher Suites 长度；41: Compression 长度
			hello[42], hello[43] = byte(len(extension)>>8), byte(len(extension))
			hello = append(hello, extension...)
			wire := []byte{0x16, 0x03, 0x03, byte(len(hello) >> 8), byte(len(hello))}
			wire = append(wire, hello...)

			if got := extractSNI(wire); got != tc.want {
				t.Fatalf("SNI 扩展长度 %d: got %q, want %q", tc.extLen, got, tc.want)
			}
		})
	}
}

// TestGuardConnRecovers 连接处理协程的 panic 兜底必须吞掉 panic。
func TestGuardConnRecovers(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer guardConn("测试")
		panic("模拟解析越界")
	}()
	<-done // panic 没被兜住的话整个测试进程会挂掉
}

func TestReadHTTPHeaderEnforcesHardLimit(t *testing.T) {
	t.Run("valid header preserves buffered body", func(t *testing.T) {
		input := "GET / HTTP/1.1\r\nHost: example.test\r\n\r\nBODY"
		reader := bufio.NewReader(strings.NewReader(input))
		header, err := readHTTPHeader(reader)
		if err != nil {
			t.Fatalf("读取合法请求头失败: %v", err)
		}
		if string(header) != "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n" {
			t.Fatalf("请求头内容不一致: %q", header)
		}
		body, err := reader.ReadString('Y')
		if err != nil || body != "BODY" {
			t.Fatalf("请求体缓冲数据丢失: body=%q err=%v", body, err)
		}
	})

	t.Run("oversized line without newline", func(t *testing.T) {
		input := strings.Repeat("A", maxHTTPHeaderBytes+1)
		header, err := readHTTPHeader(bufio.NewReaderSize(strings.NewReader(input), 1024))
		if err == nil {
			t.Fatalf("超长且未换行的请求头必须拒绝，返回 %d 字节", len(header))
		}
		if len(header) != 0 {
			t.Fatalf("超限时不应返回已累积的大缓冲区: %d", len(header))
		}
	})

	t.Run("total header size", func(t *testing.T) {
		line := "X-Test: " + strings.Repeat("x", 800) + "\r\n"
		input := "GET / HTTP/1.1\r\n" + strings.Repeat(line, 100) + "\r\n"
		_, err := readHTTPHeader(bufio.NewReaderSize(strings.NewReader(input), 2048))
		if err == nil {
			t.Fatal("总请求头超过上限时必须拒绝")
		}
	})
}

func TestProxyCloseClosesTrackedConnections(t *testing.T) {
	proxy := &Proxy{closeCh: make(chan struct{}), activeConns: make(map[net.Conn]struct{})}
	serverConn, peer := net.Pipe()
	defer peer.Close()
	if !proxy.trackConn(serverConn) {
		t.Fatal("新 Proxy 应允许登记连接")
	}

	proxy.Close()

	buf := make([]byte, 1)
	if _, err := peer.Read(buf); err == nil {
		t.Fatal("关闭 Proxy 后，活动连接应立即关闭")
	}
	if proxy.trackConn(serverConn) {
		t.Fatal("关闭后的 Proxy 不应接受新连接")
	}
}

func TestReadHTTPHeaderDoesNotConsumeBody(t *testing.T) {
	input := append([]byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"), bytes.Repeat([]byte("z"), 16)...)
	reader := bufio.NewReader(bytes.NewReader(input))
	if _, err := readHTTPHeader(reader); err != nil {
		t.Fatal(err)
	}
	body, err := reader.Peek(16)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, bytes.Repeat([]byte("z"), 16)) {
		t.Fatal("读取请求头时意外消费了请求体")
	}
}

func TestReadHTTPHeaderHandlesCRLFSplitAtBufferBoundary(t *testing.T) {
	input := "GET / HTTP/1.1\r\nHost: example.test\r\n\r\nBODY"
	reader := bufio.NewReaderSize(strings.NewReader(input), len("GET / HTTP/1.1"))
	header, err := readHTTPHeader(reader)
	if err != nil {
		t.Fatalf("CRLF 被拆分到独立缓冲片段时仍应正确读取: %v", err)
	}
	if got := extractHost(header); got != "example.test" {
		t.Fatalf("请求头提前结束，Host=%q", got)
	}
	body, err := reader.Peek(4)
	if err != nil || string(body) != "BODY" {
		t.Fatalf("请求体数据丢失: body=%q err=%v", body, err)
	}
}

func TestReadHTTPHeaderStopsSlowIncompleteLineAtDeadline(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	if err := serverConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost:"))
	}()
	_, err := readHTTPHeader(bufio.NewReader(serverConn))
	if err == nil {
		t.Fatal("未完成的慢速请求头应在读取期限到达后退出")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("期望读取超时错误，得到 %v", err)
	}
}

func TestHandleHTTPEnforcesPerProxyConcurrentLimit(t *testing.T) {
	for _, isHTTPS := range []bool{false, true} {
		name := "http"
		if isHTTPS {
			name = "https"
		}
		t.Run(name, func(t *testing.T) {
			proxy := &Proxy{
				name:        name,
				isHTTPS:     isHTTPS,
				closeCh:     make(chan struct{}),
				activeConns: make(map[net.Conn]struct{}),
			}
			proxy.liveConns.Store(maxTCPConnsPerProxy)
			serverConn, peer := net.Pipe()
			defer peer.Close()
			done := make(chan struct{})
			go func() {
				proxy.HandleHTTP(serverConn, []byte("GET / HTTP/1.1\r\n\r\n"))
				close(done)
			}()

			if !isHTTPS {
				_ = peer.SetReadDeadline(time.Now().Add(time.Second))
				response, err := bufio.NewReader(peer).ReadString('\n')
				if err != nil {
					t.Fatalf("读取 HTTP 并发限制响应失败: %v", err)
				}
				if !strings.Contains(response, "503") {
					t.Fatalf("超过并发上限应返回 503，得到 %q", response)
				}
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("超过并发上限的 HTTP 连接没有及时关闭")
			}
		})
	}
}

func TestProxyReapsIdleUDPSessions(t *testing.T) {
	idleWork, idlePeer := net.Pipe()
	activeWork, activePeer := net.Pipe()
	defer idlePeer.Close()
	defer activePeer.Close()

	now := time.Now()
	proxy := &Proxy{
		closeCh: make(chan struct{}),
		udpSessions: map[string]*udpSession{
			"idle":   {workConn: idleWork, lastUse: now.Add(-4 * time.Minute)},
			"active": {workConn: activeWork, lastUse: now.Add(-2 * time.Minute)},
		},
	}
	if got := proxy.reapUDPSessions(now); got != 1 {
		t.Fatalf("应回收 1 条空闲会话，实际回收 %d 条", got)
	}
	if len(proxy.udpSessions) != 1 {
		t.Fatalf("空闲会话回收后应保留活动会话，剩余 %d 条", len(proxy.udpSessions))
	}
	_ = idlePeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := idlePeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("空闲会话的工作连接应被关闭")
	}
	_ = activePeer.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := activePeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("活动会话不应被提前关闭")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("活动会话应保持打开，得到意外错误: %v", err)
	}
	proxy.Close()
	_ = activePeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := activePeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("关闭隧道时应回收剩余 UDP 会话")
	}
}

func TestAcceptVHostHTTPBoundsIdleHandshakes(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{}
	acceptDone := make(chan struct{})
	go func() {
		srv.acceptVHostHTTP(listener)
		close(acceptDone)
	}()

	clients := make([]net.Conn, maxVHostHandshakes+1)
	for i := range clients {
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("建立第 %d 条空闲 HTTP 连接失败: %v", i+1, err)
		}
		clients[i] = conn
	}
	defer func() {
		for _, conn := range clients {
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()

	extra := clients[len(clients)-1]
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("超过 HTTP 握手并发上限的连接应被立即关闭")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatalf("超限连接没有被及时关闭: %v", err)
	}

	srv.closeMu.Lock()
	srv.closed = true
	srv.closeMu.Unlock()
	_ = listener.Close()
	for _, conn := range clients[:maxVHostHandshakes] {
		_ = conn.Close()
	}
	select {
	case <-acceptDone:
	case <-time.After(2 * time.Second):
		t.Fatal("关闭监听器后 HTTP accept 循环未退出")
	}
}

func TestProxyUDPSessionRefreshAndRemoval(t *testing.T) {
	workConn, peer := net.Pipe()
	defer peer.Close()
	session := &udpSession{workConn: workConn, lastUse: time.Now().Add(-2 * time.Minute)}
	proxy := &Proxy{
		closeCh:     make(chan struct{}),
		udpSessions: map[string]*udpSession{"visitor": session},
	}

	now := time.Now()
	if !proxy.touchUDPSession("visitor", session, now) {
		t.Fatal("当前 UDP 会话应允许刷新活动时间")
	}
	if !session.lastUse.Equal(now) {
		t.Fatalf("UDP 会话活动时间未刷新: got=%s want=%s", session.lastUse, now)
	}

	proxy.removeUDPSession("visitor", session)
	if _, ok := proxy.udpSessions["visitor"]; ok {
		t.Fatal("工作连接结束后应立即从会话表移除")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("移除 UDP 会话时应关闭对应工作连接")
	}
}

func TestProxyUDPSessionRefreshRejectsReplacedSession(t *testing.T) {
	oldWork, oldPeer := net.Pipe()
	newWork, newPeer := net.Pipe()
	defer oldPeer.Close()
	defer newPeer.Close()
	oldSession := &udpSession{workConn: oldWork, lastUse: time.Now()}
	newSession := &udpSession{workConn: newWork, lastUse: time.Now()}
	proxy := &Proxy{
		closeCh:     make(chan struct{}),
		udpSessions: map[string]*udpSession{"visitor": newSession},
	}

	if proxy.touchUDPSession("visitor", oldSession, time.Now()) {
		t.Fatal("已被替换的旧会话不能刷新新会话状态")
	}
	proxy.removeUDPSession("visitor", oldSession)
	if proxy.udpSessions["visitor"] != newSession {
		t.Fatal("清理旧会话不能删除同源地址的新会话")
	}
	_ = newPeer.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := newPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("清理旧会话不能关闭新会话工作连接")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("新会话工作连接应保持打开，得到 %v", err)
	}
	proxy.Close()
}
