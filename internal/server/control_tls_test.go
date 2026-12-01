package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
