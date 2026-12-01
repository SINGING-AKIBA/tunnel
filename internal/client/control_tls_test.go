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
