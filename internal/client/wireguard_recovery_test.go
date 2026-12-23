package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/wireguard"
)

func TestDeviceReauthenticationPreservesPolicyOnTemporaryErrors(t *testing.T) {
	c := newWireGuardTestClient(t)
	if err := c.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardDeviceToken = "registered-device"
	}); err != nil {
		t.Fatal(err)
	}
	network := injectFakeWireGuardSession(c)
	backend := &fakeWireGuardBackend{}
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) { return backend, nil }
	if err := c.ConnectWireGuard(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer c.DisconnectWireGuard(context.Background())
	reject := func(code, reason string) error {
		t.Helper()
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()
		done := make(chan error, 1)
		go func() { done <- c.login(conn, c.Config()) }()
		if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := msg.ReadMsg(peer); err != nil {
			t.Fatal(err)
		}
		if err := msg.WriteMsg(peer, &msg.Message{Type: msg.TypeLoginResp, ErrorCode: code, Error: reason}); err != nil {
			t.Fatal(err)
		}
		return <-done
	}
	for _, reply := range []struct{ code, reason string }{
		{msg.ErrorCodeWireGuardServerNotReady, "WireGuard 服务端数据面未启用"},
		{msg.ErrorCodeWireGuardRateLimited, "rate limit reached"},
		{"", "WireGuard 注册/设备认证尝试过多，请 20 秒后重试"},
	} {
		err := reject(reply.code, reply.reason)
		if err == nil || reconnectDelay(1, err) != 30*time.Second {
			t.Fatalf("expected slow retry on temporary failure, got %v", err)
		}
		status := c.WireGuardStatus()
		if status.LastError != reply.reason || network.restoreCalls != 0 || backend.disconnectCalls != 0 {
			t.Fatalf("temporary failure should retain network policy and report error, restore=%d disconnect=%d error=%q",
				network.restoreCalls, backend.disconnectCalls, status.LastError)
		}
		if err := c.ConnectWireGuard(t.Context()); err != nil || c.WireGuardStatus().LastError != "" || network.applyCalls != 1 {
			t.Fatalf("recovery should reuse policy and clear error, got %v", err)
		}
	}
	if err := reject("", wireguard.ErrInvalidDeviceToken.Error()); err == nil || network.restoreCalls != 1 || backend.disconnectCalls != 1 {
		t.Fatalf("rejected credentials must still close the session, got %v", err)
	}
}

func TestEnrollmentKeepsExistingDeviceOnSameServer(t *testing.T) {
	t.Setenv("TUNNEL_HOME", t.TempDir())
	c := newWireGuardTestClient(t)
	d := NewDashboard(c)
	_, key, err := c.loadOrCreateWireGuardKey()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := wireguard.NewRegistry("", "10.243.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	_, first, err := reg.CreateEnrollment("user", "a", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := reg.ConsumeEnrollmentWithDeviceToken(first, "", "", key.PublicKey().String())
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.Repeat("a", 64)
	if err = c.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardDeviceToken = token
		cfg.WireGuardOnly = true
		cfg.WireGuardServerFingerprint = pin
		cfg.WireGuardUserID = "user"
		cfg.WireGuardDeviceID = "a"
	}); err != nil {
		t.Fatal(err)
	}
	_, next, err := reg.CreateEnrollment("user", "b", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	d.handleConfig(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	var old clientSettingsInput
	if err = json.Unmarshal(rec.Body.Bytes(), &old); err != nil {
		t.Fatal(err)
	}
	submit := func(address, fingerprint string, want int) {
		t.Helper()
		change := old
		change.ServerAddr = address
		code, err := wireguard.FormatEnrollmentCode(fingerprint, next)
		if err != nil {
			t.Fatal(err)
		}
		change.WireGuardEnrollmentToken = code
		data, err := json.Marshal(map[string]any{"baseline": old, "config": change})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		d.handleConfig(rec, httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewReader(data)))
		if rec.Code != want || strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), code) {
			t.Fatalf("保存邀请码返回 %d，预期 %d 且不泄露凭证", rec.Code, want)
		}
	}
	before := c.Config()
	injectFakeWireGuardSession(c)
	backend := &fakeWireGuardBackend{}
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) { return backend, nil }
	if err := c.ConnectWireGuard(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer c.DisconnectWireGuard(context.Background())
	submit(old.ServerAddr, pin, http.StatusConflict)
	submit("same-server.example.test", pin, http.StatusConflict)
	if !sameControlIdentity(before, c.Config()) || !c.Config().WireGuardOnly || len(c.reloadCh) != 0 ||
		backend.disconnectCalls != 0 {
		t.Fatal("同一服务器的重复注册不应改写身份或影响现有连接")
	}
	if _, err := reg.AuthenticateDeviceToken(c.Config().WireGuardDeviceToken, key.PublicKey().String()); err != nil {
		t.Fatalf("原设备凭证不可用: %v", err)
	}
	submit("different.example.test", strings.Repeat("b", 64), http.StatusOK)
	if got := c.Config(); got.WireGuardEnrollmentToken == "" || got.WireGuardDeviceToken != "" ||
		got.WireGuardServerKey != "" || got.WireGuardEndpoint != "" || backend.disconnectCalls != 1 {
		t.Fatal("切换服务器时应使用新邀请，不能把旧设备凭据发给新服务器")
	}
	conn, server := net.Pipe()
	defer conn.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- c.login(conn, c.Config()) }()
	if err := server.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	login, err := msg.ReadMsg(server)
	if err != nil {
		t.Fatal(err)
	}
	if login.WireGuardDeviceToken != "" || login.WireGuardDeviceID != "" || login.WireGuardUserID != "" ||
		login.WireGuardEnrollmentToken != next || login.Token != "" {
		t.Fatal("新服务器收到的登录包不应包含旧设备身份")
	}
	if err := msg.WriteMsg(server, &msg.Message{Type: msg.TypeLoginResp, Error: wireguard.ErrDuplicate.Error()}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, errWireGuardEnrollmentNeedsInput) {
		t.Fatal("服务端明确拒绝重复注册后应暂停重试")
	}
}

type timedWireGuardBackend struct {
	fakeWireGuardBackend
	last time.Time
}

func (b *timedWireGuardBackend) PeerStats() ([]wireguard.PeerStats, error) {
	return []wireguard.PeerStats{{LastHandshake: b.last}}, nil
}

func TestWireGuardStatusUsesActiveModeAndRecentHandshake(t *testing.T) {
	c := newWireGuardTestClient(t)
	injectFakeWireGuardSession(c)
	backend := &timedWireGuardBackend{last: time.Now()}
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) { return backend, nil }
	if err := c.ConnectWireGuard(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer c.DisconnectWireGuard(context.Background())
	if err := c.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardMode = "global"
		cfg.WireGuardEndpoint = ""
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.ConnectWireGuard(t.Context()); err == nil {
		t.Fatal("不应接受不完整的全局设置")
	}
	status := c.WireGuardStatus()
	if status.Mode != "app-proxy" || status.Endpoint != "127.0.0.1:51820" || status.LastError == "" {
		t.Fatalf("切换失败后应保留真实会话模式和端点，得到 %s / %s", status.Mode, status.Endpoint)
	}
	backend.last = time.Now().Add(-time.Hour)
	status = c.WireGuardStatus()
	if status.State == wireguard.ClientConnected || status.HasHandshake || !status.LastHandshake.Equal(backend.last) {
		t.Fatal("历史握手应保留时间，但不能代表当前已连接")
	}
	backend.last = time.Now()
	if got := c.WireGuardStatus(); got.State != wireguard.ClientConnected || !got.HasHandshake || got.Mode != "app-proxy" {
		t.Fatal("收到新握手后应恢复实际会话的连接状态")
	}
}

func TestWindowsGlobalCapability(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	c := newWireGuardTestClient(t)
	rec := httptest.NewRecorder()
	NewDashboard(c).handleWireGuardCapabilities(rec, httptest.NewRequest(http.MethodGet, "/api/wireguard/capabilities", nil))
	if !strings.Contains(rec.Body.String(), `"global"`) || c.Config().WireGuardMode != "app-proxy" {
		t.Fatal("Windows 应提供全局选项并默认使用应用代理")
	}
	if err := c.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardMode = "global"
		cfg.WireGuardWindowsGlobalConfirmed = true
	}); err != nil {
		t.Fatal(err)
	}
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) { return nil, errors.New("backend") }
	err := c.ConnectWireGuard(t.Context())
	if err == nil || (!hasAdminPrivileges() && !strings.Contains(err.Error(), "管理员")) ||
		(hasAdminPrivileges() && err.Error() != "backend") {
		t.Fatalf("全局模式权限判断不符合预期: %v", err)
	}
}

func TestStopAutomaticVPNWhileOfflineOrPending(t *testing.T) {
	for _, pending := range []bool{false, true} {
		c := newWireGuardTestClient(t)
		if err := c.store.Update(func(cfg *config.ClientConfig) {
			cfg.WireGuardDeviceToken = "existing-device"
			cfg.WireGuardApprovalPending = pending
		}); err != nil {
			t.Fatal(err)
		}
		if !c.WireGuardStatus().AutoConnect {
			t.Fatal("missing automatic connection status")
		}
		rec := httptest.NewRecorder()
		NewDashboard(c).handleWireGuardDisconnect(rec, httptest.NewRequest(http.MethodPost, "/api/wireguard/disconnect", nil))
		cfg := c.Config()
		if rec.Code != http.StatusOK || c.WireGuardStatus().AutoConnect || cfg.WireGuardAutoConnect ||
			cfg.WireGuardDeviceToken != "existing-device" || cfg.WireGuardApprovalPending != pending {
			t.Fatalf("failed to cancel automatic connection while preserving registration, pending=%t", pending)
		}
	}
}

func TestWindowsGlobalUpgradeRequiresConfirmation(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only upgrade")
	}
	c := newWireGuardTestClient(t)
	if err := c.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardMode = "global"
		cfg.WireGuardEnabled = true
		cfg.WireGuardAutoConnect = true
	}); err != nil {
		t.Fatal(err)
	}
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) {
		t.Fatal("old configuration must not start the backend")
		return nil, nil
	}
	old := c.Config()
	rec := httptest.NewRecorder()
	NewDashboard(c).handleWireGuardConnect(rec, httptest.NewRequest(http.MethodPost, "/api/wireguard/connect", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "确认") {
		t.Fatal("直接调用连接接口不应跳过全局确认")
	}
	c.autoConnectWireGuard(t.Context(), old)
	if !strings.Contains(c.WireGuardStatus().LastError, "确认") {
		t.Fatal("missing confirmation prompt")
	}
	baseline := clientSettingsInput{WireGuardMode: "global", WireGuardEnabled: true, WireGuardAutoConnect: true}
	incoming := baseline
	incoming.ConfirmWindowsGlobal = true
	if _, err := updateClientSettings(c.store, baseline, incoming); err != nil {
		t.Fatal(err)
	}
	if !c.Config().WireGuardWindowsGlobalConfirmed || !clientConnectionSettingsChanged(old, c.Config()) {
		t.Fatal("confirmation must allow reloading the global connection")
	}
	incoming.WireGuardMode = "app-proxy"
	if _, err := updateClientSettings(c.store, baseline, incoming); err != nil {
		t.Fatal(err)
	}
	if c.Config().WireGuardWindowsGlobalConfirmed {
		t.Fatal("returning to app-proxy must clear global mode confirmation")
	}
}

func TestWireGuardAutoRetryRespectsDisconnect(t *testing.T) {
	for _, disconnect := range []bool{false, true} {
		c := newWireGuardTestClient(t)
		injectFakeWireGuardSession(c)
		// synctest.Wait 能等到本次尝试结束，但推进虚拟时间不会同步下一次写入。
		var calls atomic.Int32
		c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) {
			if calls.Add(1) == 1 {
				return nil, errors.New("temporary failure")
			}
			return &fakeWireGuardBackend{}, nil
		}
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go c.autoConnectWireGuard(ctx, c.Config())
			synctest.Wait()
			if calls.Load() != 1 {
				t.Fatal("应立即尝试建立数据面")
			}
			if disconnect {
				rec := httptest.NewRecorder()
				NewDashboard(c).handleWireGuardDisconnect(rec, httptest.NewRequest(http.MethodPost, "/api/wireguard/disconnect", nil))
				if rec.Code != http.StatusOK {
					t.Fatal("主动断开失败")
				}
			}
			time.Sleep(4 * time.Second)
			synctest.Wait()
			attempts := calls.Load()
			if disconnect && attempts != 1 || !disconnect && (attempts != 2 || c.WireGuardStatus().State != wireguard.ClientConnected) {
				t.Fatalf("主动断开=%v，连接尝试次数=%d", disconnect, attempts)
			}
			if err := c.DisconnectWireGuard(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWireGuardAutoConnectWaitsForElevation(t *testing.T) {
	if runtime.GOOS == "windows" && !hasAdminPrivileges() {
		if _, err := newPlatformWireGuardBackend("TunnelWG"); !errors.Is(err, errWireGuardNeedsElevation) {
			t.Fatal("普通权限不应尝试创建 Windows 网卡")
		}
	}
	c := newWireGuardTestClient(t)
	calls := 0
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) {
		calls++
		return nil, fmt.Errorf("创建 VPN 网卡失败，%w", errWireGuardNeedsElevation)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.autoConnectWireGuard(ctx, c.Config())
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls != 1 || !strings.Contains(c.WireGuardStatus().LastError, "管理员") {
			t.Fatalf("权限不足时应提示授权并暂停，实际尝试 %d 次", calls)
		}
	})
}

func TestAppProxyAppliesNewDNSAndListenAddress(t *testing.T) {
	c := newWireGuardTestClient(t)
	injectFakeWireGuardSession(c)
	c.newWireGuardBackend = func(string) (wireguard.ClientBackend, error) { return &fakeWireGuardBackend{}, nil }
	var applied []wireguard.AppProxyConfig
	c.newWireGuardAppProxy = func(cfg wireguard.AppProxyConfig) (wireguard.AppProxyRunner, error) {
		applied = append(applied, cfg)
		return fakeWireGuardAppProxy{}, nil
	}
	if err := c.ConnectWireGuard(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer c.DisconnectWireGuard(context.Background())
	if err := c.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardDNSServers = []string{"10.240.0.53"}
		cfg.WireGuardProxySOCKS5Addr = "127.0.0.1:21080"
	}); err != nil {
		t.Fatal(err)
	}
	if got := c.WireGuardStatus().ProxySOCKS5; got != applied[0].SOCKS5Addr {
		t.Fatal("配置尚未生效时必须显示原监听地址")
	}
	if err := c.ConnectWireGuard(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 2 || len(applied[1].DNSServers) != 1 || applied[1].DNSServers[0] != "10.240.0.53" ||
		applied[1].SOCKS5Addr != "127.0.0.1:21080" || c.WireGuardStatus().ProxySOCKS5 != applied[1].SOCKS5Addr {
		t.Fatal("新 DNS 和监听地址未应用到代理会话")
	}
}

type tcpControlPeer struct {
	net.Conn
	ip net.IP
}

func (p tcpControlPeer) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: p.ip, Port: 7000}
}

func TestGlobalControlEndpointUsesConnectedPeer(t *testing.T) {
	c := newClientForLifecycleTest(t)
	cfg := c.Config()
	cfg.ServerAddr = "vpn.example.test"
	if got, err := c.controlEndpoint(cfg); err != nil || got != "vpn.example.test:7000" {
		t.Fatalf("未连接时应使用配置的控制地址，得到 %q", got)
	}
	c.conn = tcpControlPeer{ip: net.IPv4(192, 0, 2, 8)}
	if got, err := c.controlEndpoint(cfg); err != nil || got != "192.0.2.8:7000" {
		t.Fatalf("已连接时应使用实际控制地址，得到 %q", got)
	}
	c.conn = tcpControlPeer{ip: net.ParseIP("2001:db8::8")}
	if _, err := c.controlEndpoint(cfg); err == nil || !strings.Contains(err.Error(), "重新连接") {
		t.Fatal("切换到 Windows 全局模式时不能将已连接的 IPv6 端点替换成未验证的 IPv4 地址")
	}
}
