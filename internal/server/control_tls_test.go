package server

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadOrCreateControlTLSPersistsPinnedIdentity(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "control-cert.pem")
	keyPath := filepath.Join(dir, "control-key.pem")

	firstConfig, firstFingerprint, err := loadOrCreateControlTLS(certPath, keyPath, "vpn.example.test:51820")
	if err != nil {
		t.Fatal(err)
	}
	if firstConfig == nil || len(firstFingerprint) != 64 {
		t.Fatalf("unexpected TLS identity: config=%v fingerprint=%q", firstConfig, firstFingerprint)
	}
	if strings.Trim(firstFingerprint, "0123456789abcdef") != "" {
		t.Fatalf("fingerprint is not lowercase SHA-256 hex: %q", firstFingerprint)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// Windows 的 os.FileMode 不反映 ACL，服务端仅在 Unix 校验权限位。
	if runtime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("private key permissions = %o, want 600", keyInfo.Mode().Perm())
	}

	_, secondFingerprint, err := loadOrCreateControlTLS(certPath, keyPath, "vpn.example.test:51820")
	if err != nil {
		t.Fatal(err)
	}
	if firstFingerprint != secondFingerprint {
		t.Fatalf("control TLS fingerprint changed across restart: %q != %q", firstFingerprint, secondFingerprint)
	}
}

func TestLoadOrCreateControlTLSRejectsInsecurePrivateKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 不支持用 os.Chmod 设置 Unix 的组和其他用户权限位")
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "control-cert.pem")
	keyPath := filepath.Join(dir, "control-key.pem")
	if _, _, err := loadOrCreateControlTLS(certPath, keyPath, "vpn.example.test:51820"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOrCreateControlTLS(certPath, keyPath, "vpn.example.test:51820"); err == nil {
		t.Fatal("expected insecure control TLS private key permissions to be rejected")
	}
}

func TestLoadOrCreateControlTLSRejectsPartialIdentity(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "control-cert.pem")
	key := filepath.Join(dir, "control-key.pem")
	if _, _, err := loadOrCreateControlTLS(cert, key, ""); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.pem")
	for _, pair := range [][2]string{{cert, missing}, {missing, key}} {
		if _, _, err := loadOrCreateControlTLS(pair[0], pair[1], ""); err == nil {
			t.Fatal("证书或密钥缺失时不应悄悄更换服务器身份")
		}
		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Fatal("不应补写新的身份文件")
		}
	}
}

func TestReplayFirstByteConnPreservesTCPHalfClose(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	serverConn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()

	wrapped := &replayFirstByteConn{Conn: serverConn}
	if err := wrapped.CloseWrite(); err != nil {
		t.Fatalf("forward TCP CloseWrite: %v", err)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.Copy(io.Discard, clientConn); err != nil {
		t.Fatalf("read after half-close: %v", err)
	}
}
