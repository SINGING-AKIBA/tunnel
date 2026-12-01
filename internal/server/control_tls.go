package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"tunnel/internal/log"
)

type replayFirstByteConn struct {
	net.Conn
	first   byte
	pending bool
}

func (c *replayFirstByteConn) Read(buffer []byte) (int, error) {
	if c.pending && len(buffer) > 0 {
		buffer[0] = c.first
		c.pending = false
		return 1, nil
	}
	return c.Conn.Read(buffer)
}

// CloseWrite preserves TCP half-close semantics through the protocol-sniffing
// wrapper. Reverse-tunnel streams rely on EOF propagation for uploads and
// request/response protocols such as FTP.
func (c *replayFirstByteConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return nil
}

func (s *Server) ensureControlTLS() error {
	s.controlTLSOnce.Do(func() {
		cfg := s.store.Get()
		tlsConfig, fingerprint, err := loadOrCreateControlTLS(
			cfg.ControlTLSCertPath, cfg.ControlTLSKeyPath, cfg.WireGuardEndpoint,
		)
		if err != nil {
			s.controlTLSErr = err
			log.Errorf("初始化控制连接 TLS 失败: %v", err)
			return
		}
		s.controlTLSConfig = tlsConfig
		s.controlTLSFingerprint = fingerprint
	})
	return s.controlTLSErr
}

// ControlTLSFingerprint returns the SHA-256 fingerprint that is embedded in
// administrator-issued WireGuard invitation codes.
func (s *Server) ControlTLSFingerprint() string {
	if err := s.ensureControlTLS(); err != nil {
		return ""
	}
	return s.controlTLSFingerprint
}

func loadOrCreateControlTLS(certPath, keyPath, endpoint string) (*tls.Config, string, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if certPath == "" {
		certPath = "control-cert.pem"
	}
	if keyPath == "" {
		keyPath = "control-key.pem"
	}
	if filepath.Clean(certPath) == filepath.Clean(keyPath) {
		return nil, "", errors.New("control TLS certificate and private key paths must differ")
	}
	certInfo, certErr := os.Lstat(certPath)
	keyInfo, keyErr := os.Lstat(keyPath)
	if certErr == nil && certInfo.Mode()&os.ModeSymlink != 0 {
		return nil, "", errors.New("refusing to load a symlink control TLS certificate")
	}
	if keyErr == nil && keyInfo.Mode()&os.ModeSymlink != 0 {
		return nil, "", errors.New("refusing to load a symlink control TLS private key")
	}
	if keyErr == nil && runtime.GOOS != "windows" && keyInfo.Mode().Perm()&0o077 != 0 {
		return nil, "", errors.New("control TLS private key permissions must be 0600 or stricter")
	}
	certExists := certErr == nil
	keyExists := keyErr == nil
	if certErr != nil && !os.IsNotExist(certErr) {
		return nil, "", fmt.Errorf("stat control TLS certificate: %w", certErr)
	}
	if keyErr != nil && !os.IsNotExist(keyErr) {
		return nil, "", fmt.Errorf("stat control TLS private key: %w", keyErr)
	}
	if certExists != keyExists {
		return nil, "", errors.New("control TLS certificate and private key must either both exist or both be absent")
	}

	if !certExists {
		if err := createControlTLSFiles(certPath, keyPath, endpoint); err != nil {
			return nil, "", err
		}
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, "", fmt.Errorf("load control TLS key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, "", errors.New("control TLS certificate chain is empty")
	}
	sum := sha256.Sum256(pair.Certificate[0])
	fingerprint := hex.EncodeToString(sum[:])
	return &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13,
	}, fingerprint, nil
}

func createControlTLSFiles(certPath, keyPath, endpoint string) error {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate control TLS private key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generate control TLS certificate serial: %w", err)
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Tunnel Control"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	host := strings.TrimSpace(endpoint)
	if parsedHost, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else if host != "" {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return fmt.Errorf("create control TLS certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return fmt.Errorf("encode control TLS private key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return fmt.Errorf("create control TLS certificate directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return fmt.Errorf("create control TLS key directory: %w", err)
	}
	certTemp, err := writeTLSFileTemp(filepath.Dir(certPath), filepath.Base(certPath), certPEM, 0o644)
	if err != nil {
		return err
	}
	defer os.Remove(certTemp)
	keyTemp, err := writeTLSFileTemp(filepath.Dir(keyPath), filepath.Base(keyPath), keyPEM, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(keyTemp)
	if err := os.Rename(keyTemp, keyPath); err != nil {
		return fmt.Errorf("install control TLS private key: %w", err)
	}
	if err := os.Rename(certTemp, certPath); err != nil {
		_ = os.Remove(keyPath)
		return fmt.Errorf("install control TLS certificate: %w", err)
	}
	return nil
}

func writeTLSFileTemp(dir, name string, data []byte, mode os.FileMode) (string, error) {
	file, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return "", err
	}
	path := file.Name()
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}
