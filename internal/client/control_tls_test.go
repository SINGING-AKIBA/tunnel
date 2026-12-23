package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/wireguard"
)

func startPinnedControlTLSServer(t *testing.T) (int, string, func()) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Tunnel test control"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	fingerprint := hex.EncodeToString(sum[:])
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: privateKey}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS13,
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := tlsListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	cleanup := func() {
		_ = tlsListener.Close()
		<-done
	}
	return port, fingerprint, cleanup
}

func TestDialControlPinsInvitationTLSFingerprint(t *testing.T) {
	port, fingerprint, cleanup := startPinnedControlTLSServer(t)
	defer cleanup()
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	code, err := wireguard.FormatEnrollmentCode(fingerprint, token)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialControl(context.Background(), config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: port, WireGuardEnrollmentToken: code,
	})
	if err != nil {
		t.Fatalf("pinned TLS connection should succeed: %v", err)
	}
	_ = conn.Close()
}

func TestDialControlRejectsWrongInvitationFingerprint(t *testing.T) {
	port, _, cleanup := startPinnedControlTLSServer(t)
	defer cleanup()
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	wrongFingerprint := make([]byte, 32)
	for i := range wrongFingerprint {
		wrongFingerprint[i] = 0xff
	}
	code, err := wireguard.FormatEnrollmentCode(hex.EncodeToString(wrongFingerprint), token)
	if err != nil {
		t.Fatal(err)
	}
	_, err = dialControl(context.Background(), config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: port, WireGuardEnrollmentToken: code,
	})
	if !errors.Is(err, ErrControlTLSIdentityMismatch) {
		t.Fatalf("wrong server certificate should be rejected, got %v", err)
	}
}

func TestDialControlRequiresPinnedIdentityForDeviceCredential(t *testing.T) {
	port, _, cleanup := startPinnedControlTLSServer(t)
	defer cleanup()
	_, err := dialControl(context.Background(), config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: port,
		WireGuardDeviceToken: "device-credential",
	})
	if err == nil {
		t.Fatal("device credential must not be sent without a pinned TLS identity")
	}
}

func TestWindowsGlobalControlRejectsIPv6WithoutChangingOrdinaryDial(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("本机没有 IPv6 回环监听能力: %v", err)
	}
	defer ln.Close()
	cfg := config.ClientConfig{
		ServerAddr: "::1", ServerPort: ln.Addr().(*net.TCPAddr).Port,
		WireGuardEnabled: true, WireGuardAutoConnect: true, WireGuardMode: "app-proxy",
	}
	conn, err := dialControl(t.Context(), cfg)
	if err != nil {
		t.Fatalf("应用代理应保留双栈控制通道: %v", err)
	}
	conn.Close()
	cfg.WireGuardMode = "global"
	conn, err = dialControl(t.Context(), cfg)
	if conn != nil {
		conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Fatalf("Windows 全局模式不能建立 IPv6 控制连接，应提示需要 IPv4: %v", err)
	}
}

func TestGlobalControlKeepsPinnedTLSForHostName(t *testing.T) {
	port, pin, stop := startPinnedControlTLSServer(t)
	defer stop()
	cfg := config.ClientConfig{
		ServerAddr: "localhost", ServerPort: port, WireGuardServerFingerprint: pin,
		WireGuardMode: "global", WireGuardEnabled: true, WireGuardAutoConnect: true,
	}
	conn, err := dialControl(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok || tlsConn.ConnectionState().ServerName != cfg.ServerAddr || conn.RemoteAddr().(*net.TCPAddr).IP.To4() == nil {
		t.Fatal("全局拨号应连接 IPv4 并保留原域名的 TLS 握手")
	}
	wrongPort, _, stopWrong := startPinnedControlTLSServer(t)
	defer stopWrong()
	cfg.ServerPort = wrongPort
	if _, err := dialControl(t.Context(), cfg); !errors.Is(err, ErrControlTLSIdentityMismatch) {
		t.Fatalf("全局拨号必须拒绝证书指纹不符的服务端: %v", err)
	}
}

func TestWindowsGlobalSwitchDiscardsInFlightDualStackDial(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	before := config.ClientConfig{ServerAddr: "vpn.example.test", ServerPort: 7000, WireGuardMode: "app-proxy"}
	after := before
	after.WireGuardMode = "global"
	if !sameControlDial(before, after) {
		t.Fatal("未启用 VPN 时不应影响普通控制拨号")
	}
	after.WireGuardEnabled, after.WireGuardAutoConnect = true, true
	if sameControlDial(before, after) {
		t.Fatal("正在拨号时切到全局模式，不能沿用旧的双栈控制连接")
	}
	if !sameControlIdentity(before, after) {
		t.Fatal("模式切换不能使正在返回的设备凭证失效")
	}
	after.WireGuardAutoConnect = false
	if !sameControlDial(before, after) {
		t.Fatal("主动断开 VPN 后，普通服务分享应可以使用双栈")
	}
	after.WireGuardEnrollmentToken = "pending"
	if controlDialNetwork(after) != "tcp4" {
		t.Fatal("首次全局注册完成后会自动连接，注册控制通道必须是 IPv4")
	}
}
