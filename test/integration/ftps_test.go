package integration

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/server"
)

func testFTPSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
}

func TestFTPSImplicitPassiveModeTunnel(t *testing.T) {
	controlPort := freeLoopbackPairPort(t)
	passivePort := freeLoopbackPairPort(t)
	for passivePort == controlPort {
		passivePort = freeLoopbackPairPort(t)
	}
	serverTLS := testFTPSConfig(t)
	controlListener, err := tls.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(controlPort)), serverTLS)
	if err != nil {
		t.Fatalf("启动 FTPS 控制服务失败: %v", err)
	}
	defer controlListener.Close()
	passiveListener, err := tls.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(passivePort)), serverTLS)
	if err != nil {
		t.Fatalf("启动 FTPS 被动数据服务失败: %v", err)
	}
	defer passiveListener.Close()

	go func() {
		conn, err := controlListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = fmt.Fprint(conn, "220 implicit FTPS ready\r\n")
		var dataReady chan net.Conn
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
				dataReady = make(chan net.Conn, 1)
				go func() {
					dataConn, err := passiveListener.Accept()
					if err != nil {
						return
					}
					if tlsConn, ok := dataConn.(*tls.Conn); ok {
						if err := tlsConn.Handshake(); err != nil {
							_ = dataConn.Close()
							return
						}
					}
					dataReady <- dataConn
				}()
				_, _ = fmt.Fprintf(conn, "227 Entering Passive Mode (127,0,0,1,%d,%d)\r\n", passivePort/256, passivePort%256)
			case "LIST":
				_, _ = fmt.Fprint(conn, "150 opening encrypted data connection\r\n")
				dataConn := <-dataReady
				_, _ = io.WriteString(dataConn, "file-over-ftps.txt\r\n")
				_ = dataConn.Close()
				_, _ = fmt.Fprint(conn, "226 encrypted transfer complete\r\n")
			case "QUIT":
				_, _ = fmt.Fprint(conn, "221 goodbye\r\n")
				return
			default:
				_, _ = fmt.Fprint(conn, "200 ok\r\n")
			}
		}
	}()

	bindPort := freePort(t)
	token := "ftps-integration-token"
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

	proxies, err := clientBuildFTPProxiesForTest("ftps", controlPort, passivePort)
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
	waitProxyOnline(t, cli, "ftps", 10*time.Second)
	waitProxyOnline(t, cli, fmt.Sprintf("ftps-pasv-%d", passivePort), 10*time.Second)

	clientTLS := &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	controlAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(controlPort))
	ftpConn, err := tls.Dial("tcp", controlAddr, clientTLS)
	if err != nil {
		t.Fatalf("TLS 连接 FTPS 控制隧道失败: %v", err)
	}
	defer ftpConn.Close()
	_ = ftpConn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(ftpConn)
	readResponse := func(prefix string) string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("读取 FTPS 响应失败: %v", err)
		}
		if !strings.HasPrefix(line, prefix) {
			t.Fatalf("FTPS 响应错误: expected=%q got=%q", prefix, line)
		}
		return strings.TrimSpace(line)
	}
	command := func(value, prefix string) string {
		t.Helper()
		if _, err := fmt.Fprintf(ftpConn, "%s\r\n", value); err != nil {
			t.Fatalf("发送 FTPS 命令失败: %v", err)
		}
		return readResponse(prefix)
	}
	readResponse("220")
	command("USER test", "331")
	command("PASS test", "230")
	pasv := command("PASV", "227")
	start := strings.Index(pasv, "(")
	end := strings.Index(pasv, ")")
	if start < 0 || end <= start {
		t.Fatalf("FTPS PASV 响应格式错误: %s", pasv)
	}
	parts := strings.Split(pasv[start+1:end], ",")
	if len(parts) != 6 {
		t.Fatalf("FTPS PASV 字段数量错误: %s", pasv)
	}
	host := strings.Join(parts[:4], ".")
	p1, _ := strconv.Atoi(parts[4])
	p2, _ := strconv.Atoi(parts[5])
	dataPort := p1*256 + p2
	if dataPort != passivePort {
		t.Fatalf("FTPS PASV 端口错误: got=%d want=%d", dataPort, passivePort)
	}
	dataConn, err := tls.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(dataPort)), clientTLS)
	if err != nil {
		t.Fatalf("TLS 连接 FTPS 被动数据隧道失败: %v", err)
	}
	_ = dataConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprint(ftpConn, "LIST\r\n"); err != nil {
		t.Fatal(err)
	}
	readResponse("150")
	listing, err := io.ReadAll(dataConn)
	_ = dataConn.Close()
	if err != nil {
		t.Fatalf("读取 FTPS 列表失败: %v", err)
	}
	if !strings.Contains(string(listing), "file-over-ftps.txt") {
		t.Fatalf("FTPS 列表内容错误: %q", listing)
	}
	readResponse("226")
	command("QUIT", "221")
}
