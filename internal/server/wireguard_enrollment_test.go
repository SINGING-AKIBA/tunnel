package server

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/wireguard"
)

type captureWireGuardBackend struct {
	state     wireguard.State
	syncCalls int
}

func (b *captureWireGuardBackend) Sync(state wireguard.State) error {
	b.state = state
	b.syncCalls++
	return nil
}

func (b *captureWireGuardBackend) Close() error { return nil }

func TestEnrollWireGuardUsesIdentityBoundToInvitation(t *testing.T) {
	registry, err := wireguard.NewRegistry("", "10.250.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	_, enrollmentToken, err := registry.CreateEnrollment("alice", "alice-laptop", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPath := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(privateKeyPath, []byte(serverPrivate.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	backend := &captureWireGuardBackend{}
	srv := &Server{
		wireguardRegistry: registry,
		wireguardBackend:  backend,
	}
	response, err := srv.enrollWireGuard(&msg.Message{
		WireGuardEnrollmentToken: enrollmentToken,
		WireGuardPublicKey:       clientPrivate.PublicKey().String(),
		// 用户 ID 和设备 ID 故意留空：邀请码记录是身份的唯一来源。
	}, config.ServerConfig{
		WireGuardInterface:      "wg-test",
		WireGuardPrivateKeyPath: privateKeyPath,
		WireGuardEndpoint:       "vpn.example.com:51820",
		WireGuardIPv4Address:    "10.250.0.254/24",
	})
	if err != nil {
		t.Fatal(err)
	}

	device, err := registry.Get("alice-laptop")
	if err != nil {
		t.Fatal(err)
	}
	if device.UserID != "alice" || device.PublicKey != clientPrivate.PublicKey().String() {
		t.Fatalf("unexpected enrolled device: %+v", device)
	}
	if device.ApprovalStatus != "approved" || !device.Enabled || response.WireGuardApprovalPending {
		t.Fatalf("default invitation flow should auto-approve: device=%+v response=%+v", device, response)
	}
	if response.WireGuardDeviceToken == "" {
		t.Fatal("first enrollment must return a one-time device credential")
	}
	if _, err := registry.AuthenticateDeviceToken(response.WireGuardDeviceToken, clientPrivate.PublicKey().String()); err != nil {
		t.Fatalf("issued device credential should authenticate: %v", err)
	}
	if response.WireGuardServerKey != serverPrivate.PublicKey().String() ||
		response.WireGuardEndpoint != "vpn.example.com:51820" ||
		response.WireGuardAddress4 != device.Address4+"/32" ||
		len(response.WireGuardAllowedIPs) != 1 ||
		response.WireGuardAllowedIPs[0] != "10.250.0.254/32" {
		t.Fatalf("unexpected enrollment response: %+v", response)
	}
	if backend.syncCalls != 1 || backend.state.Devices["alice-laptop"].PublicKey != clientPrivate.PublicKey().String() {
		t.Fatalf("server backend was not synchronized with enrolled device: %+v", backend)
	}
}

func TestWireGuardEnrollmentCanRequireAdminApproval(t *testing.T) {
	registry, err := wireguard.NewRegistry("", "10.250.1.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	_, invitation, err := registry.CreateEnrollment("", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPath := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(privateKeyPath, []byte(serverPrivate.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := &captureWireGuardBackend{}
	srv := &Server{wireguardRegistry: registry, wireguardBackend: backend}
	cfg := config.DefaultServerConfig()
	cfg.WireGuardInterface = "wg-test"
	cfg.WireGuardPrivateKeyPath = privateKeyPath
	cfg.WireGuardEndpoint = "vpn.example.com:51820"
	cfg.WireGuardIPv4Address = "10.250.1.254/24"
	cfg.WireGuardRequireApproval = true

	response, err := srv.enrollWireGuard(&msg.Message{
		WireGuardEnrollmentToken: invitation,
		WireGuardPublicKey:       clientPrivate.PublicKey().String(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !response.WireGuardApprovalPending || response.WireGuardDeviceToken == "" {
		t.Fatalf("new device should receive a credential and pending status: %+v", response)
	}
	device, err := registry.Get(response.WireGuardDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if device.ApprovalStatus != "pending" || device.Enabled || backend.state.Devices[device.ID].Enabled {
		t.Fatalf("pending device must not be installed as an active peer: device=%+v backend=%+v", device, backend.state.Devices[device.ID])
	}

	pendingResponse, err := srv.authenticateWireGuardDevice(&msg.Message{
		WireGuardDeviceToken: response.WireGuardDeviceToken,
		WireGuardPublicKey:   clientPrivate.PublicKey().String(),
	}, cfg)
	if err != nil || !pendingResponse.WireGuardApprovalPending {
		t.Fatalf("pending device should reauthenticate and remain pending: response=%+v err=%v", pendingResponse, err)
	}

	if _, err := registry.SetApproval(device.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncWireGuard(registry.Snapshot()); err != nil {
		t.Fatal(err)
	}
	if !backend.state.Devices[device.ID].Enabled {
		t.Fatalf("approved device was not synchronized into the active peer state: %+v", backend.state.Devices[device.ID])
	}
	approvedResponse, err := srv.authenticateWireGuardDevice(&msg.Message{
		WireGuardDeviceToken: response.WireGuardDeviceToken,
		WireGuardPublicKey:   clientPrivate.PublicKey().String(),
	}, cfg)
	if err != nil || approvedResponse.WireGuardApprovalPending {
		t.Fatalf("approved device should reauthenticate without pending state: response=%+v err=%v", approvedResponse, err)
	}
}

func TestHandleLoginUsesInvitationAndDeviceCredentialWithoutGlobalToken(t *testing.T) {
	registry, err := wireguard.NewRegistry("", "10.251.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	_, invitation, err := registry.CreateEnrollment("alice", "alice-laptop", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPath := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(privateKeyPath, []byte(serverPrivate.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := &captureWireGuardBackend{}
	cfg := config.DefaultServerConfig()
	cfg.Token = "server-global-secret"
	cfg.BindAddr = "0.0.0.0"
	cfg.BindPort = 7000
	cfg.WireGuardInterface = "wg-test"
	cfg.WireGuardPrivateKeyPath = privateKeyPath
	cfg.ControlTLSCertPath = filepath.Join(t.TempDir(), "control-cert.pem")
	cfg.ControlTLSKeyPath = filepath.Join(t.TempDir(), "control-key.pem")
	cfg.WireGuardEndpoint = "vpn.example.com:51820"
	cfg.WireGuardIPv4Address = "10.251.0.254/24"
	store, err := config.NewStore("", func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		store:             store,
		wireguardRegistry: registry,
		wireguardBackend:  backend,
		ctlHub:            newControlHub(),
		pendingWork:       make(map[string]*pendingWork),
		portUsed:          make(map[portKey]string),
		vhostHTTPmap:      make(map[string]*Proxy),
		vhostHTTPSmap:     make(map[string]*Proxy),
		closeCh:           make(chan struct{}),
	}

	first := wireGuardLoginForTest(t, srv, &msg.Message{
		Type: msg.TypeLogin, Hostname: "alice-laptop", InstanceID: "alice-device",
		WireGuardEnrollmentToken: invitation,
		WireGuardPublicKey:       clientPrivate.PublicKey().String(),
	})
	if first.Error != "" || !first.WireGuardOnly || first.WireGuardDeviceToken == "" {
		t.Fatalf("invitation should authenticate a VPN-only device without the shared token: %+v", first)
	}

	second := wireGuardLoginForTest(t, srv, &msg.Message{
		Type: msg.TypeLogin, Hostname: "alice-laptop", InstanceID: "alice-device",
		WireGuardDeviceToken: first.WireGuardDeviceToken,
		WireGuardPublicKey:   clientPrivate.PublicKey().String(),
	})
	if second.Error != "" || !second.WireGuardOnly || second.WireGuardDeviceToken != "" {
		t.Fatalf("device credential should reauthenticate without reissuing the secret: %+v", second)
	}

	if err := registry.Revoke("alice-laptop"); err != nil {
		t.Fatal(err)
	}
	third := wireGuardLoginForTest(t, srv, &msg.Message{
		Type: msg.TypeLogin, Hostname: "alice-laptop", InstanceID: "alice-device",
		WireGuardDeviceToken: first.WireGuardDeviceToken,
		WireGuardPublicKey:   clientPrivate.PublicKey().String(),
	})
	if !strings.Contains(third.Error, wireguard.ErrRevoked.Error()) {
		t.Fatalf("revoked device must be denied with a clear reason, got %+v", third)
	}
	for i := 0; i < wireGuardAuthMaxFailures; i++ {
		srv.wireGuardAuthLimiter.fail("pipe")
	}
	limited := wireGuardLoginForTest(t, srv, &msg.Message{
		Type: msg.TypeLogin, WireGuardDeviceToken: first.WireGuardDeviceToken,
		WireGuardPublicKey: clientPrivate.PublicKey().String(),
	})
	if limited.Error == "" || limited.ErrorCode != msg.ErrorCodeWireGuardRateLimited {
		t.Fatalf("expected temporary rate limit, got code %q", limited.ErrorCode)
	}
}

func wireGuardLoginForTest(t *testing.T, srv *Server, login *msg.Message) *msg.Message {
	t.Helper()
	if err := srv.ensureControlTLS(); err != nil {
		t.Fatalf("initialize test control TLS: %v", err)
	}
	rawClient, serverConn := net.Pipe()
	clientConn := tls.Client(rawClient, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true})
	done := make(chan struct{})
	go func() {
		srv.handleNewConn(serverConn)
		close(done)
	}()
	if err := clientConn.Handshake(); err != nil {
		_ = clientConn.Close()
		t.Fatalf("client TLS handshake: %v", err)
	}
	if err := msg.WriteMsg(clientConn, login); err != nil {
		_ = clientConn.Close()
		t.Fatalf("write login request: %v", err)
	}
	response, err := msg.ReadMsg(clientConn)
	if err != nil {
		_ = clientConn.Close()
		t.Fatalf("read login response: %v", err)
	}
	_ = clientConn.Close()
	<-done
	return response
}

func TestWireGuardOnlyControlRejectsReverseTunnelManagement(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	control := newControl(nil, "wireguard-only", serverConn, &msg.Message{}, true)

	if err := control.handleMsg(&msg.Message{
		Type:    msg.TypeNewProxy,
		Proxies: []*msg.ProxyConf{{Name: "forbidden", Type: "tcp", LocalPort: 22, Enabled: true}},
	}); err == nil {
		t.Fatal("WireGuard-only session must not create reverse tunnel proxies")
	}
	if err := control.handleMsg(&msg.Message{Type: msg.TypeCloseProxy, ProxyName: "existing"}); err == nil {
		t.Fatal("WireGuard-only session must not close reverse tunnel proxies")
	}
	if err := control.handleMsg(&msg.Message{Type: msg.TypePong}); err != nil {
		t.Fatalf("WireGuard-only session should still accept heartbeat: %v", err)
	}
}

func TestWireGuardAuthLimiterBlocksRepeatedFailures(t *testing.T) {
	var limiter wireGuardAuthLimiter
	for i := 0; i < wireGuardAuthMaxFailures; i++ {
		if allowed, _ := limiter.allow("198.51.100.10"); !allowed {
			t.Fatalf("attempt %d should be allowed before threshold", i+1)
		}
		limiter.fail("198.51.100.10")
	}
	if allowed, wait := limiter.allow("198.51.100.10"); allowed || wait <= 0 {
		t.Fatalf("source should be blocked after repeated failures, allowed=%t wait=%s", allowed, wait)
	}
}

func TestHandleLoginDataPlaneNotReadyDoesNotConsumeAuthFailures(t *testing.T) {
	registry, err := wireguard.NewRegistry("", "10.252.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	_, invitation, err := registry.CreateEnrollment("alice", "alice-laptop", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultServerConfig()
	cfg.Token = "server-global-secret"
	cfg.ControlTLSCertPath = filepath.Join(t.TempDir(), "control-cert.pem")
	cfg.ControlTLSKeyPath = filepath.Join(t.TempDir(), "control-key.pem")
	cfg.WireGuardInterface = ""
	cfg.WireGuardPrivateKeyPath = ""
	cfg.WireGuardEndpoint = ""
	cfg.WireGuardStatePath = ""
	store, err := config.NewStore("", func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		store:             store,
		wireguardRegistry: registry,
		ctlHub:            newControlHub(),
		pendingWork:       make(map[string]*pendingWork),
		portUsed:          make(map[portKey]string),
		vhostHTTPmap:      make(map[string]*Proxy),
		vhostHTTPSmap:     make(map[string]*Proxy),
		closeCh:           make(chan struct{}),
	}

	for attempt := 1; attempt <= wireGuardAuthMaxFailures+1; attempt++ {
		response := wireGuardLoginForTest(t, srv, &msg.Message{
			Type: msg.TypeLogin, Hostname: "alice-laptop", InstanceID: "alice-device",
			WireGuardEnrollmentToken: invitation,
			WireGuardPublicKey:       clientPrivate.PublicKey().String(),
		})
		if response.ErrorCode != msg.ErrorCodeWireGuardServerNotReady {
			t.Fatalf("attempt %d error code = %q, want %q (response=%+v)",
				attempt, response.ErrorCode, msg.ErrorCodeWireGuardServerNotReady, response)
		}
	}
	if allowed, wait := srv.wireGuardAuthLimiter.allow("pipe"); !allowed || wait != 0 {
		t.Fatalf("server readiness failures must not consume auth-failure budget: allowed=%t wait=%s", allowed, wait)
	}
	if enrollments := registry.ListEnrollments(); len(enrollments) != 1 || enrollments[0].UsedAt != nil {
		t.Fatalf("readiness failures must not consume invitation: %+v", enrollments)
	}
}

func TestRunFailsFastForPartiallyConfiguredWireGuard(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.WireGuardStatePath = ""
	cfg.WireGuardIPv4Pool = "10.253.0.0/24"
	cfg.WireGuardIPv6Pool = ""
	cfg.WireGuardEndpoint = "vpn.example.com:51820"
	cfg.WireGuardInterface = ""
	cfg.WireGuardPrivateKeyPath = ""
	store, err := config.NewStore("", func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store)
	err = srv.Run()
	if err == nil || !strings.Contains(err.Error(), "数据面未启用") {
		t.Fatalf("Run() error = %v, want fail-fast for partial WireGuard config", err)
	}
}

func TestWireGuardCredentialsRequireTLSEvenWithGlobalToken(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.Token = "shared-global-token"
	store, err := config.NewStore("", func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{store: store}

	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		srv.handleNewConn(serverConn)
		close(done)
	}()
	if err := msg.WriteMsg(clientConn, &msg.Message{
		Type:                     msg.TypeLogin,
		Token:                    "shared-global-token",
		WireGuardEnrollmentToken: "one-time-invite",
		WireGuardPublicKey:       "client-public-key",
	}); err != nil {
		t.Fatal(err)
	}
	response, err := msg.ReadMsg(clientConn)
	if err != nil {
		t.Fatal(err)
	}
	_ = clientConn.Close()
	<-done
	if !strings.Contains(response.Error, "TLS") {
		t.Fatalf("plaintext WireGuard credential request should be rejected before readiness/auth checks: %+v", response)
	}
}

func TestWireGuardAuthenticationFailureClassification(t *testing.T) {
	for _, err := range []error{
		wireguard.ErrInvalidEnrollmentToken,
		wireguard.ErrInvalidDeviceToken,
		wireguard.ErrInvalidKey,
	} {
		if !isWireGuardAuthenticationFailure(err) {
			t.Errorf("%v should count as a credential failure", err)
		}
	}
	for _, err := range []error{
		wireguard.ErrRevoked,
		wireguard.ErrDeviceDisabled,
		wireguard.ErrQuotaExceeded,
		errors.New("WireGuard 服务端数据面未启用"),
		errors.New("同步 WireGuard peer 失败"),
	} {
		if isWireGuardAuthenticationFailure(err) {
			t.Errorf("%v must not count as a credential failure", err)
		}
	}
}
