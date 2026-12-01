package server

import (
	"io"
	"net"
	"os"
	"path/filepath"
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
	if keyInfo.Mode().Perm() != 0o600 {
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
