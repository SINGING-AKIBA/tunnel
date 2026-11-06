package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestParseShortID(t *testing.T) {
	shortID, value, err := parseShortID("01AB")
	if err != nil {
		t.Fatal(err)
	}
	if value != "01ab" {
		t.Fatalf("规范化 Short ID 不匹配：got=%q", value)
	}
	if shortID[0] != 0x01 || shortID[1] != 0xab {
		t.Fatalf("Short ID 内容不匹配：%x", shortID)
	}
	for _, b := range shortID[2:] {
		if b != 0 {
			t.Fatalf("短 Short ID 的剩余字节必须补零：%x", shortID)
		}
	}

	randomID, randomText, err := parseShortID("")
	if err != nil {
		t.Fatal(err)
	}
	if len(randomText) != 16 {
		t.Fatalf("随机 Short ID 应为 16 位十六进制：%q", randomText)
	}
	decoded, err := hex.DecodeString(randomText)
	if err != nil || !bytes.Equal(decoded, randomID[:]) {
		t.Fatalf("随机 Short ID 编码不匹配：%q，%v", randomText, err)
	}
}

func TestParseShortIDRejectsInvalidValues(t *testing.T) {
	for _, value := range []string{"1", "123", "12345678901234567", "gg", "01 2"} {
		t.Run(value, func(t *testing.T) {
			if _, _, err := parseShortID(value); err == nil {
				t.Fatalf("无效 Short ID 应被拒绝：%q", value)
			}
		})
	}
}

func TestGenerateUUID(t *testing.T) {
	value, raw, err := generateUUID()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 16 {
		t.Fatalf("UUID 原始字节长度错误：%d", len(raw))
	}
	if len(value) != 36 || value[14] != '4' {
		t.Fatalf("UUID v4 格式错误：%q", value)
	}
	if value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b' {
		t.Fatalf("UUID variant 位错误：%q", value)
	}
}

func TestReadVLESSRequest(t *testing.T) {
	expectedUUID := []byte("0123456789abcdef")
	raw := makeVLESSRequest(expectedUUID, 0, 0, 1, 8080, 2, testDomain)

	request, err := readVLESSRequest(bytes.NewReader(raw), expectedUUID)
	if err != nil {
		t.Fatal(err)
	}
	if request.port != 8080 || request.domain != testDomain {
		t.Fatalf("VLESS 请求解析结果不匹配：%+v", request)
	}
}

func TestReadVLESSRequestRejectsInvalidInput(t *testing.T) {
	expectedUUID := []byte("0123456789abcdef")
	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "truncated header", raw: []byte{0, 1, 2}},
		{name: "wrong version", raw: makeVLESSRequest(expectedUUID, 1, 0, 1, 8080, 2, testDomain)},
		{name: "wrong UUID", raw: makeVLESSRequest([]byte("fedcba9876543210"), 0, 0, 1, 8080, 2, testDomain)},
		{name: "addons not empty", raw: makeVLESSRequest(expectedUUID, 0, 1, 1, 8080, 2, testDomain)},
		{name: "UDP command", raw: makeVLESSRequest(expectedUUID, 0, 0, 2, 8080, 2, testDomain)},
		{name: "zero port", raw: makeVLESSRequest(expectedUUID, 0, 0, 1, 0, 2, testDomain)},
		{name: "non-domain address", raw: makeVLESSRequest(expectedUUID, 0, 0, 1, 8080, 1, testDomain)},
		{name: "empty domain", raw: makeVLESSRequest(expectedUUID, 0, 0, 1, 8080, 2, "")},
		{name: "invalid domain", raw: makeVLESSRequest(expectedUUID, 0, 0, 1, 8080, 2, "bad/domain")},
		{name: "truncated domain", raw: makeVLESSRequest(expectedUUID, 0, 0, 1, 8080, 2, testDomain)[:24]},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := readVLESSRequest(bytes.NewReader(test.raw), expectedUUID); err == nil {
				t.Fatal("无效 VLESS 请求必须被拒绝")
			}
		})
	}
}

func makeVLESSRequest(uuid []byte, version, addons, command byte, port uint16, addressType byte, domain string) []byte {
	raw := make([]byte, 0, 23+len(domain))
	raw = append(raw, version)
	raw = append(raw, uuid...)
	raw = append(raw, addons, command, byte(port>>8), byte(port), addressType, byte(len(domain)))
	raw = append(raw, domain...)
	return raw
}

func TestBuildShareLink(t *testing.T) {
	link := buildShareLink("127.0.0.1", 44333, "00000000-0000-4000-8000-000000000001", "www.example.com", "public-key", "0123456789abcdef")
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "vless" || parsed.User.Username() != "00000000-0000-4000-8000-000000000001" {
		t.Fatalf("分享链接基本字段错误：%s", link)
	}
	if parsed.Host != "127.0.0.1:44333" {
		t.Fatalf("分享链接地址错误：%s", parsed.Host)
	}
	query := parsed.Query()
	for key, expected := range map[string]string{
		"encryption": "none",
		"security":   "reality",
		"sni":        "www.example.com",
		"fp":         "chrome",
		"pbk":        "public-key",
		"sid":        "0123456789abcdef",
		"type":       "tcp",
	} {
		if query.Get(key) != expected {
			t.Fatalf("分享链接参数 %s 错误：got=%q want=%q", key, query.Get(key), expected)
		}
	}
}


func TestRelayBidirectionalPreservesResponseAfterTargetHalfClose(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()

	targetDone := make(chan error, 1)
	go func() {
		conn, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			targetDone <- acceptErr
			return
		}
		defer conn.Close()
		request, readErr := io.ReadAll(conn)
		if readErr != nil {
			targetDone <- readErr
			return
		}
		if string(request) != "request-payload" {
			targetDone <- fmt.Errorf("unexpected request payload: %q", request)
			return
		}
		if _, writeErr := io.WriteString(conn, "response-after-request"); writeErr != nil {
			targetDone <- writeErr
			return
		}
		if closeWriter, ok := conn.(interface{ CloseWrite() error }); ok {
			targetDone <- closeWriter.CloseWrite()
			return
		}
		targetDone <- nil
	}()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverSide := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			serverSide <- conn
		}
	}()
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	proxyConn := <-serverSide
	defer proxyConn.Close()

	targetConn, err := net.Dial("tcp", targetListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer targetConn.Close()

	if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	relayDone := make(chan error, 1)
	go func() {
		relayDone <- relayBidirectional(proxyConn, targetConn)
	}()

	if _, err := io.WriteString(clientConn, "request-payload"); err != nil {
		t.Fatal(err)
	}
	if closeWriter, ok := clientConn.(interface{ CloseWrite() error }); ok {
		if err := closeWriter.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	response, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("读取目标响应失败：%v", err)
	}
	if string(response) != "response-after-request" {
		t.Fatalf("目标响应丢失：%q", response)
	}
	select {
	case err := <-targetDone:
		if err != nil {
			t.Fatalf("目标服务处理失败：%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("目标服务未完成半关闭响应")
	}
	select {
	case err := <-relayDone:
		if err != nil {
			t.Fatalf("双向转发失败：%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("双向转发未在半关闭后正常结束")
	}
}

func TestValidHost(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "::1", "www.example.com", "tunnel-reality-test.invalid"} {
		if !validHost(value) {
			t.Errorf("有效 host 被拒绝：%q", value)
		}
	}
	for _, value := range []string{"", " bad.example", "bad/path", "bad:port", "-bad.example", "bad..example", strings.Repeat("a", 254)} {
		if validHost(value) {
			t.Errorf("无效 host 被接受：%q", value)
		}
	}
}
