package reality

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// TestXrayClientInterop 使用独立 Xray 客户端验证 REALITY + VLESS TCP。
// 本测试只在 CI 显式提供 TUNNEL_XRAY_BIN 时运行，服务端本身不依赖 Xray。
func TestXrayClientInterop(t *testing.T) {
	xrayBin := os.Getenv("TUNNEL_XRAY_BIN")
	if xrayBin == "" {
		t.Skip("未设置 TUNNEL_XRAY_BIN，跳过外部 Xray 互操作测试")
	}
	if _, err := os.Stat(xrayBin); err != nil {
		t.Fatalf("Xray 测试客户端不可用: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoListener.Close()
	echoAddr := echoListener.Addr().String()
	echoPort, err := strconv.Atoi(mustSplitHostPort(t, echoAddr))
	if err != nil {
		t.Fatal(err)
	}
	go serveEcho(echoListener)

	// REALITY uses this fixed TLS target for ServerHello camouflage and
	// unauthenticated fallback. It is local to the test and never client-controlled.
	fallbackTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer fallbackTLS.Close()

	realityListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer realityListener.Close()
	realityPort := realityListener.Addr().(*net.TCPAddr).Port

	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [8]byte
	copy(shortID[:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef})
	const clientUUID = "00000000-0000-4000-8000-000000000015"
	uuidBytes, err := hex.DecodeString("00000000000040008000000000000015")
	if err != nil {
		t.Fatal(err)
	}
	config := Config{
		PrivateKey:       privateKey,
		ServerNames:      map[string]struct{}{"www.example.com": {}},
		ShortIDs:         map[[8]byte]struct{}{shortID: {}},
		MaxTimeDiff:      2 * time.Minute,
		FallbackTarget:   fallbackTLS.Listener.Addr().String(),
		HandshakeTimeout: 15 * time.Second,
		FallbackTimeout:  30 * time.Second,
		Show:             true,
	}

	serverResult := make(chan error, 1)
	serverState := make(chan string, 16)
	go func() {
		conn, err := realityListener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		serverState <- "TCP accepted"
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		tlsConn, info, err := Accept(ctx, conn, config)
		if err != nil {
			serverResult <- fmt.Errorf("REALITY Accept 失败: %w", err)
			return
		}
		serverState <- fmt.Sprintf("REALITY handshake complete; hybrid=%t", info.HybridKeyShare)
		if !info.HybridKeyShare {
			_ = tlsConn.Close()
			serverResult <- fmt.Errorf("Xray ClientHello 未提供 X25519MLKEM768 key share")
			return
		}
		serverResult <- serveVLESSInterop(tlsConn, uuidBytes, echoAddr, serverState)
	}()

	socksPort, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	xrayConfig := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"listen":   "127.0.0.1",
				"port":     socksPort,
				"protocol": "socks",
				"settings": map[string]any{
					"auth": "noauth",
					"udp":  false,
				},
			},
		},
		"outbounds": []any{
			map[string]any{
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{
						map[string]any{
							"address": "127.0.0.1",
							"port":    realityPort,
							"users": []any{
								map[string]any{"id": clientUUID, "encryption": "none"},
							},
						},
					},
				},
				"streamSettings": map[string]any{
					"network":  "raw",
					"security": "reality",
					"realitySettings": map[string]any{
						"fingerprint": "chrome",
						"serverName":  "www.example.com",
						"password":    publicKey,
						"shortId":     hex.EncodeToString(shortID[:]),
						"spiderX":     "/",
					},
				},
			},
		},
	}
	configBytes, err := json.MarshalIndent(xrayConfig, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	configPath := t.TempDir() + string(os.PathSeparator) + "xray.json"
	if err := os.WriteFile(configPath, configBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, xrayBin, "run", "-c", configPath)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 Xray 测试客户端失败: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	if err := waitForTCP(ctx, socksAddr); err != nil {
		t.Fatalf("Xray SOCKS 入站未就绪: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	socksConn, err := socks5Connect(socksAddr, net.ParseIP("127.0.0.1").To4(), echoPort)
	if err != nil {
		t.Fatalf("经 Xray SOCKS 建立 VLESS 连接失败: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	payload := []byte("Tunnel native REALITY interoperability")
	if _, err := socksConn.Write(payload); err != nil {
		_ = socksConn.Close()
		t.Fatalf("发送测试 payload 失败: %v", err)
	}
	response := make([]byte, len(payload))
	if _, err := io.ReadFull(socksConn, response); err != nil {
		_ = socksConn.Close()
		var serverErr string
		select {
		case err := <-serverResult:
			serverErr = errString(err)
		default:
			serverErr = "server handler has not returned"
		}
		t.Fatalf("读取 VLESS 回显失败: %v; server=%s; stages=%v\nstdout:\n%s\nstderr:\n%s", err, serverErr, collectServerState(serverState), stdout.String(), stderr.String())
	}
	_ = socksConn.Close()
	if !bytes.Equal(response, payload) {
		t.Fatalf("VLESS 回显内容不匹配: got=%q want=%q", response, payload)
	}

	select {
	case err := <-serverResult:
		if err != nil {
			t.Fatalf("服务端互操作处理失败: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("等待 REALITY 服务端结束超时: %v", ctx.Err())
	}
}

func TestInvalidClientUsesFixedFallback(t *testing.T) {
	fallbackRequests := make(chan string, 1)
	fallbackTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackRequests <- r.URL.Path
		_, _ = io.WriteString(w, "fallback-ok")
	}))
	defer fallbackTLS.Close()

	realityListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer realityListener.Close()

	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [8]byte
	shortID[0] = 1
	config := Config{
		PrivateKey:       privateKey,
		ServerNames:      map[string]struct{}{"www.example.com": {}},
		ShortIDs:         map[[8]byte]struct{}{shortID: {}},
		MaxTimeDiff:      2 * time.Minute,
		FallbackTarget:   fallbackTLS.Listener.Addr().String(),
		HandshakeTimeout: 5 * time.Second,
		FallbackTimeout:  5 * time.Second,
	}

	serverResult := make(chan error, 1)
	go func() {
		conn, err := realityListener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		_, _, err = Accept(context.Background(), conn, config)
		serverResult <- err
	}()

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // The fallback uses httptest's self-signed certificate.
			ServerName:         "www.example.com",
			NextProtos:         []string{"http/1.1"},
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, realityListener.Addr().String())
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	response, err := client.Get("https://www.example.com/fallback-check")
	if err != nil {
		t.Fatalf("无效 REALITY 客户端未能通过固定 fallback 完成 TLS 请求: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		t.Fatalf("读取 fallback 响应失败: %v", readErr)
	}
	if response.StatusCode != http.StatusOK || string(body) != "fallback-ok" {
		t.Fatalf("fallback 响应不匹配: status=%d body=%q", response.StatusCode, body)
	}

	select {
	case path := <-fallbackRequests:
		if path != "/fallback-check" {
			t.Fatalf("fallback 收到意外路径: %q", path)
		}
	case <-time.After(time.Second):
		t.Fatal("固定 fallback target 未收到请求")
	}

	select {
	case err := <-serverResult:
		if err == nil {
			t.Fatal("缺少 REALITY 认证元数据的普通 TLS 客户端不应被认证")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fallback 连接关闭后 REALITY Accept 未返回")
	}
}

func serveEcho(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}()
	}
}

func serveVLESSInterop(conn net.Conn, expectedUUID []byte, target string, state chan<- string) error {
	defer conn.Close()
	header := make([]byte, 18)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("读取 VLESS request header 失败: %w", err)
	}
	if header[0] != 0 || !bytes.Equal(header[1:17], expectedUUID) {
		return fmt.Errorf("VLESS version 或 UUID 不匹配")
	}
	state <- fmt.Sprintf("VLESS request header received; addons=%d", header[17])
	addonsLen := int(header[17])
	if addonsLen > 0 {
		addons := make([]byte, addonsLen)
		if _, err := io.ReadFull(conn, addons); err != nil {
			return fmt.Errorf("读取 VLESS addons 失败: %w", err)
		}
	}
	var command [1]byte
	if _, err := io.ReadFull(conn, command[:]); err != nil {
		return fmt.Errorf("读取 VLESS command 失败: %w", err)
	}
	if command[0] != 1 {
		return fmt.Errorf("PoC 只接受 VLESS TCP command")
	}
	state <- "VLESS TCP request parsed"
	var portBytes [2]byte
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return fmt.Errorf("读取 VLESS 目标端口失败: %w", err)
	}
	var addressType [1]byte
	if _, err := io.ReadFull(conn, addressType[:]); err != nil {
		return fmt.Errorf("读取 VLESS 地址类型失败: %w", err)
	}
	switch addressType[0] {
	case 1:
		var address [4]byte
		if _, err := io.ReadFull(conn, address[:]); err != nil {
			return fmt.Errorf("读取 VLESS IPv4 地址失败: %w", err)
		}
	case 2:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return fmt.Errorf("读取 VLESS 域名长度失败: %w", err)
		}
		if length[0] == 0 {
			return fmt.Errorf("VLESS 域名长度不能为空")
		}
		domain := make([]byte, int(length[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return fmt.Errorf("读取 VLESS 域名失败: %w", err)
		}
	case 3:
		var address [16]byte
		if _, err := io.ReadFull(conn, address[:]); err != nil {
			return fmt.Errorf("读取 VLESS IPv6 地址失败: %w", err)
		}
	default:
		return fmt.Errorf("VLESS 地址类型非法: %d", addressType[0])
	}

	targetConn, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		return fmt.Errorf("连接测试回显服务失败: %w", err)
	}
	defer targetConn.Close()
	state <- "echo target connected"
	if _, err := conn.Write([]byte{0, 0}); err != nil {
		return fmt.Errorf("发送 VLESS response header 失败: %w", err)
	}
	state <- "VLESS response header sent"

	type copyResult struct {
		direction string
		err       error
	}
	done := make(chan copyResult, 2)
	go func() {
		n, err := io.Copy(targetConn, conn)
		state <- fmt.Sprintf("client-to-target copied=%d err=%v", n, err)
		if err == nil {
			if closeWriter, ok := targetConn.(interface{ CloseWrite() error }); ok {
				err = closeWriter.CloseWrite()
			}
		}
		done <- copyResult{direction: "client-to-target", err: err}
	}()
	go func() {
		n, err := io.Copy(conn, targetConn)
		state <- fmt.Sprintf("target-to-client copied=%d err=%v", n, err)
		if err == nil {
			if closeWriter, ok := conn.(interface{ CloseWrite() error }); ok {
				err = closeWriter.CloseWrite()
			}
		}
		done <- copyResult{direction: "target-to-client", err: err}
	}()
	first := <-done
	if first.err != nil {
		_ = targetConn.Close()
		_ = conn.Close()
	}
	second := <-done
	_ = targetConn.Close()
	_ = conn.Close()
	if first.err != nil {
		return fmt.Errorf("%s 转发失败：%w", first.direction, first.err)
	}
	if second.err != nil {
		return fmt.Errorf("%s 转发失败：%w", second.direction, second.err)
	}
	return nil
}

func socks5Connect(proxyAddr string, targetIP net.IP, targetPort int) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if methodReply != [2]byte{5, 0} {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 no-auth 协商失败: %v", methodReply)
	}
	ip := targetIP.To4()
	if ip == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("测试目标必须是 IPv4")
	}
	request := []byte{5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(targetPort >> 8), byte(targetPort)}
	if _, err := conn.Write(request); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var replyHeader [4]byte
	if _, err := io.ReadFull(conn, replyHeader[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if replyHeader[0] != 5 || replyHeader[1] != 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT 失败: %v", replyHeader)
	}
	var boundAddressLen int
	switch replyHeader[3] {
	case 1:
		boundAddressLen = 4
	case 4:
		boundAddressLen = 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		boundAddressLen = int(length[0])
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 reply 地址类型非法: %d", replyHeader[3])
	}
	bound := make([]byte, boundAddressLen+2)
	if _, err := io.ReadFull(conn, bound); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn, nil
}

func waitForTCP(ctx context.Context, address string) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func freeTCPPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func mustSplitHostPort(t *testing.T, address string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func collectServerState(state <-chan string) []string {
	var messages []string
	for {
		select {
		case message := <-state:
			messages = append(messages, message)
		default:
			return messages
		}
	}
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}
