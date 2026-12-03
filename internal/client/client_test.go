package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/msg"
)

func newClientForLifecycleTest(t *testing.T) *Client {
	t.Helper()
	store, err := config.NewStore(filepath.Join(t.TempDir(), "client.json"), config.DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	return New(store)
}

func TestClientCloseWaitsForActiveReadSession(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	clientConn, peer := net.Pipe()
	defer peer.Close()
	if !cli.beginSession(clientConn) {
		t.Fatal("未关闭的客户端应允许启动会话")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cli.endSession()
		_ = cli.readLoop(clientConn)
	}()

	cli.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close 应关闭控制连接并等待 readLoop 退出")
	}
	if cli.beginSession(clientConn) {
		t.Fatal("Close 后不能再启动新会话")
	}
}

func TestClientCloseSerializesWorkerWaitGroupStarts(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	clientConn, peer := net.Pipe()
	defer peer.Close()
	if !cli.beginSession(clientConn) {
		t.Fatal("未关闭的客户端应允许启动会话")
	}
	go func() {
		<-cli.closeCh
		cli.endSession()
	}()

	started := make(chan struct{})
	var startOnce sync.Once
	var starter sync.WaitGroup
	starter.Add(1)
	go func() {
		defer starter.Done()
		for i := 0; i < 1000; i++ {
			ctx, ok := cli.startWorker()
			if !ok {
				return
			}
			startOnce.Do(func() { close(started) })
			go func(ctx context.Context) {
				defer cli.workerWg.Done()
				<-ctx.Done()
			}(ctx)
		}
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("并发测试未能启动工作协程")
	}
	cli.Close()
	starter.Wait()
	if _, ok := cli.startWorker(); ok {
		cli.workerWg.Done()
		t.Fatal("Close 返回后不应再允许增加工作连接 WaitGroup")
	}
}

func TestClientSessionCancellationClosesActiveTCPWork(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	workConn, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cli.handleTCPWorkConn(ctx, workConn, listener.Addr().String(), "tcp")
		close(done)
	}()

	localConn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer localConn.Close()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("会话取消后，TCP 工作连接没有及时关闭")
	}
}

func TestClientSessionCancellationClosesActiveUDPWork(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	localConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localConn.Close()

	workConn, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cli.handleUDPWorkConn(ctx, workConn, localConn.LocalAddr().String(), "udp")
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("会话取消后，UDP 工作连接没有及时关闭")
	}
}

func TestReportProxiesNormalizesOnlyItsSnapshot(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	if err := cli.store.Set(config.ClientConfig{
		Proxies: []*msg.ProxyConf{{
			Type: "tcp", LocalPort: 22, Enabled: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	clientConn, peer := net.Pipe()
	defer clientConn.Close()
	defer peer.Close()
	cli.mu.Lock()
	cli.conn = clientConn
	cli.mu.Unlock()

	result := make(chan error, 1)
	go func() { result <- cli.reportProxies() }()
	report, err := msg.ReadMsg(peer)
	if err != nil {
		t.Fatalf("读取隧道上报消息失败: %v", err)
	}
	if err := <-result; err != nil {
		t.Fatalf("上报隧道失败: %v", err)
	}
	if len(report.Proxies) != 1 || report.Proxies[0].LocalIP != "127.0.0.1" || report.Proxies[0].Name == "" {
		t.Fatalf("上报副本应补齐默认本地地址和名称: %+v", report.Proxies)
	}

	stored := cli.store.Get()
	if len(stored.Proxies) != 1 || stored.Proxies[0].LocalIP != "" || stored.Proxies[0].Name != "" {
		t.Fatalf("reportProxies 不应修改 Store 中的配置对象: %+v", stored.Proxies)
	}
}

func TestLoginAutoEnrollmentSavesWireGuardConfig(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	keyPath := filepath.Join(t.TempDir(), "client.key")
	if err := cli.store.Set(config.ClientConfig{
		ServerAddr: "server.example", ServerPort: 7000, Token: "control-token",
		WireGuardPrivateKeyPath:  keyPath,
		WireGuardEnrollmentToken: "invite-code",
	}); err != nil {
		t.Fatal(err)
	}
	clientConn, peer := net.Pipe()
	defer clientConn.Close()
	defer peer.Close()
	serverDone := make(chan error, 1)
	go func() {
		login, err := msg.ReadMsg(peer)
		if err != nil {
			serverDone <- err
			return
		}
		if login.WireGuardEnrollmentToken != "invite-code" || login.WireGuardUserID != "" ||
			login.WireGuardDeviceID != "" || login.WireGuardPublicKey == "" {
			serverDone <- fmt.Errorf("unexpected enrollment login: %+v", login)
			return
		}
		serverDone <- msg.WriteMsg(peer, &msg.Message{
			Type: msg.TypeLoginResp, RunID: "run-1", Server: "server.example:7000",
			WireGuardServerKey: "server-public-key", WireGuardEndpoint: "server.example:51820",
			WireGuardAllowedIPs: []string{"10.240.0.1/32"}, WireGuardAddress4: "10.240.1.1/32",
			WireGuardKeepaliveSeconds: 25,
			WireGuardDeviceToken:      "issued-device-credential",
			WireGuardOnly:             false,
			WireGuardApprovalPending:  true,
		})
	}()
	if err := cli.login(clientConn); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	got := cli.Config()
	if got.WireGuardEnrollmentToken != "" || !got.WireGuardEnabled || !got.WireGuardAutoConnect {
		t.Fatalf("enrollment state not updated: %+v", got)
	}
	if got.WireGuardServerKey != "server-public-key" || got.WireGuardEndpoint != "server.example:51820" ||
		got.WireGuardAddress4 != "10.240.1.1/32" || len(got.WireGuardAllowedIPs) != 1 ||
		got.WireGuardDeviceToken != "issued-device-credential" || !got.WireGuardApprovalPending {
		t.Fatalf("WireGuard config or pending approval state not saved: %+v", got)
	}
}

func TestLoginReauthenticatesWithScopedDeviceCredential(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	keyPath := filepath.Join(t.TempDir(), "client.key")
	if err := cli.store.Set(config.ClientConfig{
		ServerAddr: "server.example", ServerPort: 7000,
		WireGuardPrivateKeyPath: keyPath,
		WireGuardDeviceToken:    "persisted-device-credential",
		WireGuardEnabled:        true,
		WireGuardAutoConnect:    true,
	}); err != nil {
		t.Fatal(err)
	}
	clientConn, peer := net.Pipe()
	defer clientConn.Close()
	defer peer.Close()
	serverDone := make(chan error, 1)
	go func() {
		login, err := msg.ReadMsg(peer)
		if err != nil {
			serverDone <- err
			return
		}
		if login.Token != "" || login.WireGuardEnrollmentToken != "" ||
			login.WireGuardDeviceToken != "persisted-device-credential" ||
			login.WireGuardPublicKey == "" {
			serverDone <- fmt.Errorf("unexpected device reauthentication login: %+v", login)
			return
		}
		serverDone <- msg.WriteMsg(peer, &msg.Message{
			Type: msg.TypeLoginResp, RunID: "run-device", Server: "server.example:7000",
			WireGuardServerKey: "server-public-key", WireGuardEndpoint: "server.example:51820",
			WireGuardAllowedIPs: []string{"10.240.0.1/32"}, WireGuardAddress4: "10.240.1.1/32",
			WireGuardKeepaliveSeconds: 25, WireGuardOnly: true,
		})
	}()
	if err := cli.login(clientConn); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	got := cli.Config()
	if got.WireGuardDeviceToken != "persisted-device-credential" || !got.WireGuardOnly {
		t.Fatalf("device reauthentication state not preserved: %+v", got)
	}
}

func TestWireGuardStatusAndConnectRespectPendingApproval(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	if err := cli.store.Set(config.ClientConfig{
		WireGuardEnabled: true, WireGuardApprovalPending: true,
	}); err != nil {
		t.Fatal(err)
	}
	status := cli.WireGuardStatus()
	if string(status.State) != "pending" || status.LastError == "" {
		t.Fatalf("WireGuard status should report pending approval: %+v", status)
	}
	if err := cli.ConnectWireGuard(context.Background()); !errors.Is(err, ErrWireGuardApprovalPending) {
		t.Fatalf("ConnectWireGuard error = %v, want ErrWireGuardApprovalPending", err)
	}
	if delay := reconnectDelay(1, ErrWireGuardApprovalPending); delay != 30*time.Second {
		t.Fatalf("pending approval reconnect delay = %s, want 30s", delay)
	}
}

func TestWireGuardOnlyClientDoesNotReportReverseProxies(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	if err := cli.store.Set(config.ClientConfig{
		WireGuardOnly: true,
		Proxies:       []*msg.ProxyConf{{Name: "private-service", Type: "tcp", LocalPort: 22, Enabled: true}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := cli.reportProxies(); err != nil {
		t.Fatalf("WireGuard-only client should not send reverse proxy registrations: %v", err)
	}
}

func TestNotifyReloadClosesActiveControlConnection(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	clientConn, peer := net.Pipe()
	defer peer.Close()
	cli.mu.Lock()
	cli.conn = clientConn
	cli.mu.Unlock()

	cli.NotifyReload()
	select {
	case <-cli.reloadCh:
	default:
		t.Fatal("reload signal was not queued")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("active control connection should be closed to unblock readLoop")
	}
}

func TestLoginReturnsTypedWireGuardServerNotReadyError(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	keyPath := filepath.Join(t.TempDir(), "client.key")
	if err := cli.store.Set(config.ClientConfig{
		ServerAddr: "server.example", ServerPort: 7000,
		WireGuardPrivateKeyPath:  keyPath,
		WireGuardEnrollmentToken: "invite-code",
	}); err != nil {
		t.Fatal(err)
	}
	clientConn, peer := net.Pipe()
	defer clientConn.Close()
	defer peer.Close()
	serverDone := make(chan error, 1)
	go func() {
		if _, err := msg.ReadMsg(peer); err != nil {
			serverDone <- err
			return
		}
		serverDone <- msg.WriteMsg(peer, &msg.Message{
			Type:      msg.TypeLoginResp,
			Error:     "WireGuard 服务端数据面未启用",
			ErrorCode: msg.ErrorCodeWireGuardServerNotReady,
		})
	}()
	err := cli.login(clientConn)
	if !errors.Is(err, ErrWireGuardServerNotReady) {
		t.Fatalf("login error = %v, want ErrWireGuardServerNotReady", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestReconnectDelaySlowsDownForWireGuardServerReadinessErrors(t *testing.T) {
	if got := reconnectDelay(1, ErrWireGuardServerNotReady); got != 30*time.Second {
		t.Fatalf("server-not-ready retry delay = %s, want 30s", got)
	}
}
