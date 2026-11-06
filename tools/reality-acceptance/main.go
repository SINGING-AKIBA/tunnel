package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"os"
	"os/signal"

	"tunnel/internal/reality"
)

const testDomain = "tunnel-reality-test.invalid"

type vlessRequest struct {
	port   uint16
	domain string
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:44333", "REALITY 测试监听地址；默认只监听本机")
	publicHost := flag.String("public-host", "", "分享链接使用的服务端 IP 或域名；监听 0.0.0.0 时必须指定")
	serverName := flag.String("sni", "www.example.com", "REALITY SNI")
	shortIDValue := flag.String("short-id", "", "REALITY Short ID（最多 16 位十六进制；留空则随机生成）")
	maxTimeDiff := flag.Duration("max-time-diff", 2*time.Minute, "REALITY 客户端最大时间差")
	socksPort := flag.Int("socks-port", 10808, "v2rayN 本地 SOCKS 端口，仅用于生成测试命令")
	allowRemote := flag.Bool("allow-remote", false, "明确允许监听非 loopback 地址；测试服务仍只转发到本机固定 echo")
	flag.Parse()

	if err := run(*listenAddr, *publicHost, *serverName, *shortIDValue, *maxTimeDiff, *socksPort, *allowRemote); err != nil {
		log.Printf("REALITY 验收服务退出：%v", err)
		os.Exit(1)
	}
}

func run(listenAddr, publicHost, serverName, shortIDValue string, maxTimeDiff time.Duration, socksPort int, allowRemote bool) error {
	bindHost, bindPortText, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("监听地址必须是 IP:port：%w", err)
	}
	bindIP := net.ParseIP(bindHost)
	if bindIP == nil {
		return fmt.Errorf("监听地址必须使用 IP，不能使用主机名")
	}
	bindPort, err := strconv.Atoi(bindPortText)
	if err != nil || bindPort < 0 || bindPort > 65535 {
		return fmt.Errorf("监听端口必须在 0-65535 之间")
	}
	if !bindIP.IsLoopback() && !allowRemote {
		return errors.New("默认只允许监听 loopback；如需远程 v2rayN 验收，请显式传入 -allow-remote")
	}
	if maxTimeDiff <= 0 {
		return errors.New("客户端最大时间差必须大于 0")
	}
	if socksPort < 1 || socksPort > 65535 {
		return errors.New("SOCKS 端口必须在 1-65535 之间")
	}
	if !validHost(serverName) {
		return errors.New("REALITY SNI 必须是有效 IP 或域名")
	}

	if publicHost == "" {
		if !bindIP.IsLoopback() {
			return errors.New("非 loopback 监听必须通过 -public-host 指定客户端可访问的服务器地址")
		}
		publicHost = bindIP.String()
	}
	if !validHost(publicHost) {
		return errors.New("public-host 必须是有效 IP 或域名")
	}

	shortID, shortIDText, err := parseShortID(shortIDValue)
	if err != nil {
		return err
	}
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("生成临时 REALITY 密钥失败：%w", err)
	}
	uuid, uuidBytes, err := generateUUID()
	if err != nil {
		return fmt.Errorf("生成临时 VLESS UUID 失败：%w", err)
	}

	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("启动本机 echo 目标失败：%w", err)
	}
	defer echoListener.Close()
	echoPort := echoListener.Addr().(*net.TCPAddr).Port
	echoServer := &http.Server{
		Handler:           http.HandlerFunc(serveEchoHTTP),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       10 * time.Second,
	}
	defer echoServer.Close()
	go func() {
		if err := echoServer.Serve(echoListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("本机 echo 服务异常：%v", err)
		}
	}()

	fallbackTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Tunnel REALITY fixed fallback\n")
	}))
	defer fallbackTLS.Close()

	config := reality.Config{
		PrivateKey:            privateKey,
		ServerNames:           map[string]struct{}{serverName: {}},
		ShortIDs:              map[[8]byte]struct{}{shortID: {}},
		MaxTimeDiff:           maxTimeDiff,
		FallbackTarget:        fallbackTLS.Listener.Addr().String(),
		HandshakeTimeout:      15 * time.Second,
		FallbackTimeout:       30 * time.Second,
		FallbackUploadLimit:   32 << 10,
		FallbackDownloadLimit: 32 << 10,
		Show:                  true,
	}
	if err := config.Validate(); err != nil {
		return fmt.Errorf("REALITY 测试配置无效：%w", err)
	}

	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("监听 REALITY 端口失败：%w", err)
	}
	defer listener.Close()
	actualPort := listener.Addr().(*net.TCPAddr).Port

	publicKey := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	shareLink := buildShareLink(publicHost, actualPort, uuid, serverName, publicKey, shortIDText)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	fmt.Println("Tunnel REALITY / VLESS v0 TCP 验收服务已启动（仅用于 Gate 0，不是生产监听器）")
	fmt.Printf("监听地址：%s\n", listener.Addr())
	fmt.Printf("VLESS 分享链接：\n%s\n", shareLink)
	fmt.Printf("测试目标：http://%s:%d/healthz\n", testDomain, echoPort)
	fmt.Printf("PowerShell 测试命令：\ncurl.exe --socks5-hostname 127.0.0.1:%d http://%s:%d/healthz\n", socksPort, testDomain, echoPort)
	fmt.Println("安全边界：只接受本次生成的 UUID，并且只转发到本机固定 echo 服务；不提供任意目标代理。")
	if !bindIP.IsLoopback() {
		fmt.Println("注意：当前监听可被远程访问，请仅开放本次测试 TCP 端口，验收结束后立即停止服务。")
	}
	fmt.Println("按 Ctrl+C 停止。")

	var workers sync.WaitGroup
	slots := make(chan struct{}, 16)
	for {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			if ctx.Err() != nil {
				break
			}
			return fmt.Errorf("接收连接失败：%w", acceptErr)
		}
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				handleConn(ctx, conn, config, uuidBytes, echoListener.Addr().String(), echoPort)
			}()
		default:
			_ = conn.Close()
			log.Printf("测试连接数已达上限，拒绝新连接")
		}
	}
	workers.Wait()
	return nil
}

func handleConn(ctx context.Context, conn net.Conn, config reality.Config, expectedUUID []byte, echoAddr string, echoPort int) {
	defer conn.Close()

	tlsConn, info, err := reality.Accept(ctx, conn, config)
	if err != nil {
		log.Printf("REALITY 握手未通过或已进入固定 fallback：%v", err)
		return
	}
	defer tlsConn.Close()
	log.Printf("REALITY 握手成功：SNI=%s，hybrid=%t", info.ServerName, info.HybridKeyShare)

	_ = tlsConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	request, err := readVLESSRequest(tlsConn, expectedUUID)
	if err != nil {
		log.Printf("VLESS 请求被拒绝：%v", err)
		return
	}
	if request.domain != testDomain || int(request.port) != echoPort {
		log.Printf("VLESS 目标不在测试 allowlist 中：%s:%d", request.domain, request.port)
		return
	}

	targetConn, err := net.DialTimeout("tcp", echoAddr, 3*time.Second)
	if err != nil {
		log.Printf("连接本机固定 echo 服务失败：%v", err)
		return
	}
	defer targetConn.Close()

	_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Minute))
	if _, err := tlsConn.Write([]byte{0, 0}); err != nil {
		log.Printf("发送 VLESS response header 失败：%v", err)
		return
	}
	log.Printf("VLESS UUID 认证成功，已连接固定测试目标 %s:%d", request.domain, request.port)

	if err := relayBidirectional(tlsConn, targetConn); err != nil {
		log.Printf("VLESS TCP 双向转发结束：%v", err)
	}
}

func relayBidirectional(clientConn, targetConn net.Conn) error {
	type copyResult struct {
		direction string
		bytes     int64
		err       error
	}
	results := make(chan copyResult, 2)

	copyStream := func(direction string, dst, src net.Conn) {
		copied, err := io.Copy(dst, src)
		if err == nil {
			if closeWriter, ok := dst.(interface{ CloseWrite() error }); ok {
				if closeErr := closeWriter.CloseWrite(); closeErr != nil {
					err = fmt.Errorf("半关闭写方向失败：%w", closeErr)
				}
			}
		}
		results <- copyResult{direction: direction, bytes: copied, err: err}
	}
	go copyStream("client->target", targetConn, clientConn)
	go copyStream("target->client", clientConn, targetConn)

	first := <-results
	if first.err != nil {
		_ = clientConn.Close()
		_ = targetConn.Close()
	}
	second := <-results
	_ = clientConn.Close()
	_ = targetConn.Close()

	if first.err != nil {
		return fmt.Errorf("%s 转发 %d 字节后失败：%w", first.direction, first.bytes, first.err)
	}
	if second.err != nil {
		return fmt.Errorf("%s 转发 %d 字节后失败：%w", second.direction, second.bytes, second.err)
	}
	log.Printf("VLESS TCP 双向转发完成：client->target=%d 字节，target->client=%d 字节", bytesForDirection(first, second, "client->target"), bytesForDirection(first, second, "target->client"))
	return nil
}

func bytesForDirection(first, second struct {
	direction string
	bytes     int64
	err       error
}, direction string) int64 {
	if first.direction == direction {
		return first.bytes
	}
	if second.direction == direction {
		return second.bytes
	}
	return 0
}

func readVLESSRequest(r io.Reader, expectedUUID []byte) (vlessRequest, error) {
	var header [18]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return vlessRequest{}, fmt.Errorf("读取 VLESS request header 失败：%w", err)
	}
	if header[0] != 0 {
		return vlessRequest{}, fmt.Errorf("不支持 VLESS version：%d", header[0])
	}
	if len(expectedUUID) != 16 || subtle.ConstantTimeCompare(header[1:17], expectedUUID) != 1 {
		return vlessRequest{}, errors.New("VLESS UUID 认证失败")
	}
	if header[17] != 0 {
		return vlessRequest{}, errors.New("测试服务只支持空 Flow / 空 addons")
	}

	var command [1]byte
	if _, err := io.ReadFull(r, command[:]); err != nil {
		return vlessRequest{}, fmt.Errorf("读取 VLESS command 失败：%w", err)
	}
	if command[0] != 1 {
		return vlessRequest{}, fmt.Errorf("测试服务只支持 TCP command，收到 %d", command[0])
	}

	var portBytes [2]byte
	if _, err := io.ReadFull(r, portBytes[:]); err != nil {
		return vlessRequest{}, fmt.Errorf("读取 VLESS 目标端口失败：%w", err)
	}
	port := uint16(portBytes[0])<<8 | uint16(portBytes[1])
	if port == 0 {
		return vlessRequest{}, errors.New("VLESS 目标端口不能为 0")
	}

	var addressType [1]byte
	if _, err := io.ReadFull(r, addressType[:]); err != nil {
		return vlessRequest{}, fmt.Errorf("读取 VLESS 地址类型失败：%w", err)
	}
	if addressType[0] != 2 {
		return vlessRequest{}, fmt.Errorf("测试服务只接受域名地址类型，收到 %d", addressType[0])
	}

	var domainLength [1]byte
	if _, err := io.ReadFull(r, domainLength[:]); err != nil {
		return vlessRequest{}, fmt.Errorf("读取 VLESS 域名长度失败：%w", err)
	}
	if domainLength[0] == 0 {
		return vlessRequest{}, errors.New("VLESS 目标域名不能为空")
	}
	domainBytes := make([]byte, int(domainLength[0]))
	if _, err := io.ReadFull(r, domainBytes); err != nil {
		return vlessRequest{}, fmt.Errorf("读取 VLESS 目标域名失败：%w", err)
	}
	domain := string(domainBytes)
	if !validHost(domain) {
		return vlessRequest{}, errors.New("VLESS 目标域名格式非法")
	}
	return vlessRequest{port: port, domain: domain}, nil
}

func serveEchoHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if r.Method != http.MethodGet || r.URL.Path != "/healthz" {
		http.NotFound(w, r)
		return
	}
	_, _ = io.WriteString(w, "Tunnel REALITY acceptance OK\n")
}

func parseShortID(value string) ([8]byte, string, error) {
	var shortID [8]byte
	if value == "" {
		if _, err := rand.Read(shortID[:]); err != nil {
			return shortID, "", fmt.Errorf("生成 Short ID 失败：%w", err)
		}
		return shortID, hex.EncodeToString(shortID[:]), nil
	}
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < 2 || len(value) > 16 || len(value)%2 != 0 {
		return shortID, "", errors.New("Short ID 必须是 2-16 位偶数长度十六进制字符串")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return shortID, "", errors.New("Short ID 必须是十六进制字符串")
	}
	copy(shortID[:], decoded)
	return shortID, value, nil
}

func generateUUID() (string, []byte, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	value := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
	return value, raw[:], nil
}

func buildShareLink(host string, port int, uuid, serverName, publicKey, shortID string) string {
	query := url.Values{}
	query.Set("encryption", "none")
	query.Set("security", "reality")
	query.Set("sni", serverName)
	query.Set("fp", "chrome")
	query.Set("pbk", publicKey)
	query.Set("sid", shortID)
	query.Set("type", "tcp")
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(uuid),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: query.Encode(),
		Fragment: "Tunnel-REALITY-Gate0",
	}
	return u.String()
}

func validHost(value string) bool {
	if value == "" || len(value) > 253 || strings.TrimSpace(value) != value {
		return false
	}
	if net.ParseIP(value) != nil {
		return true
	}
	if strings.ContainsAny(value, "/?#@:\\ \t\r\n") {
		return false
	}
	value = strings.TrimSuffix(value, ".")
	if value == "" {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') &&
				(ch < '0' || ch > '9') && ch != '-' {
				return false
			}
		}
	}
	return true
}
