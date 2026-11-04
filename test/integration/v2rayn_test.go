package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

// TestTLSPassthroughThroughTCPTunnel 验证 TLS 握手与加密应用数据由两端直接完成，
// Tunnel 只转发原始 TCP 字节流，不终止或修改 TLS。
func TestTLSPassthroughThroughTCPTunnel(t *testing.T) {
	const serverName = "v2rayn.example.test"

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试 TLS 私钥失败: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("生成测试证书序列号失败: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("生成测试 TLS 证书失败: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析测试 TLS 证书失败: %v", err)
	}
	certificate := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privateKey,
		Leaf:        leaf,
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	innerListener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("启动内网 TLS 服务失败: %v", err)
	}
	defer innerListener.Close()
	innerPort := innerListener.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			conn, err := innerListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	bindPort := freePort(t)
	remotePort := freePort(t)
	token := "tls-passthrough-integration-token"
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	defer srv.Close()
	waitListen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error",
		Proxies: []*msg.ProxyConf{{
			Name: "vless-reality-tcp-test", Type: "tcp",
			AppProtocol: "vless-reality-tcp", LocalIP: "127.0.0.1",
			LocalPort: innerPort, RemotePort: remotePort, Enabled: true,
		}},
	})
	cli := client.New(cliStore)
	go cli.Run()
	defer cli.Close()
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "vless-reality-tcp-test", 10*time.Second)

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort)),
		&tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("经 TCP 隧道建立端到端 TLS 会话失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	for _, payload := range []string{
		"v2rayN TLS passthrough",
		"TLS application payload remains opaque to Tunnel",
	} {
		if _, err := conn.Write([]byte(payload)); err != nil {
			t.Fatalf("经隧道发送 TLS 应用数据失败: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("经隧道读取 TLS 应用数据失败: %v", err)
		}
		if string(got) != payload {
			t.Fatalf("TLS 应用数据不一致: got=%q want=%q", got, payload)
		}
	}
}
