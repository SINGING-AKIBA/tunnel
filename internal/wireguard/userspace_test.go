package wireguard

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestUserspaceRejectsInvalidInput(t *testing.T) {
	b := NewUserspaceClientBackend()
	for _, cfg := range []ClientConfig{{}, {Address4: "10.0.0.2"}, {Address6: "10.0.0.2/32"}, {Address4: "0.0.0.0/0"}} {
		if err := b.Connect(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "隧道地址") {
			t.Errorf("无效地址没有被拦截: %v", err)
		}
	}
	for _, tc := range []struct{ network, address string }{
		{"tcp", "example.invalid:443"}, {"udp", "10.1.0.1:0"}, {"unix", "10.1.0.1:80"}, {"tcp4", "[::1]:80"}, {"udp6", "192.0.2.1:53"},
	} {
		if c, err := b.DialContext(t.Context(), tc.network, tc.address); c != nil || err == nil || errors.Is(err, net.ErrClosed) {
			t.Errorf("接受了错误的拨号请求 %v", tc)
		}
	}
}

// 真实 WireGuard 加密流量只发送到回环地址。两端网卡、DNS 和 TCP 监听均在进程内部。
func TestUserspaceWireGuardEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	serverKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	public := clientKey.PublicKey()
	serverIP := netip.MustParseAddr("192.0.2.123")
	tunnel, network, err := netstack.CreateNetTUN([]netip.Addr{serverIP}, nil, defaultMTU)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := startWireGuardEngine(tunnel, fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=10.240.1.2/32\n\n", serverKey[:], public[:]))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	ipc, err := engine.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(ipc, "listen_port=")
	port, _, _ := strings.Cut(rest, "\n")
	if !ok || port == "0" {
		t.Fatal("没有分配 UDP 端口")
	}
	dns, err := network.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, 53))
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	payload := bytes.Repeat([]byte("tunnel-wireguard"), 4096)
	start := func(port uint16) *httptest.Server {
		listener, err := network.ListenTCPAddrPort(netip.AddrPortFrom(serverIP, port))
		if err != nil {
			t.Fatal(err)
		}
		server := &httptest.Server{
			Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if host, _, _ := net.SplitHostPort(r.RemoteAddr); host != "10.240.1.2" {
					t.Errorf("请求来源 %s 不是隧道客户端", r.RemoteAddr)
				}
				_, _ = w.Write(payload)
			})},
		}
		if port == 443 {
			server.StartTLS()
		} else {
			server.Start()
		}
		return server
	}
	plain, secure := start(80), start(443)
	defer plain.Close()
	defer secure.Close()
	cfg := ClientConfig{
		PrivateKey: clientKey.String(), ServerKey: serverKey.PublicKey().String(),
		Endpoint: net.JoinHostPort("127.0.0.1", port), Keepalive: 25 * time.Second,
		Address4: "10.240.1.2/32", AllowedIPs: []string{"0.0.0.0/0"},
	}
	backend := NewUserspaceClientBackend()
	if err := backend.Connect(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	for {
		peers, err := backend.PeerStats()
		if err != nil || len(peers) != 1 {
			t.Fatalf("读取对端失败: %v", err)
		}
		if !peers[0].LastHandshake.IsZero() {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("用户态 WireGuard 握手超时")
		case <-time.After(20 * time.Millisecond):
		}
	}
	testMixedUserspaceProxy(t, ctx, backend, dns, secure, payload)
	peers, err := backend.PeerStats()
	if err != nil || len(peers) != 1 || peers[0].ReceiveBytes < uint64(len(payload)) || peers[0].TransmitBytes == 0 {
		t.Fatalf("统计错误: %v %v", peers, err)
	}
	if err := backend.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if conn, err := backend.DialContext(ctx, "tcp", "127.0.0.1:80"); conn != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("断开后意外回落到本机网络: %v", err)
	}
	if err := backend.Connect(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := backend.Disconnect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("断开未遵循取消信号: %v", err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	if err := backend.Connect(t.Context(), cfg); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("已关闭的后端仍可连接: %v", err)
	}
}

func testMixedUserspaceProxy(t *testing.T, ctx context.Context, backend *UserspaceClientBackend, dns net.PacketConn, secure *httptest.Server, payload []byte) {
	t.Helper()
	const mixed = "127.0.0.1:0"
	proxy, err := NewAppProxy(AppProxyConfig{
		TunnelDial: backend.DialContext, DNSServers: []string{"192.0.2.123"},
		SOCKS5Addr: mixed, HTTPConnectAddr: mixed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = proxy.Start(); err != nil {
		t.Fatal(err)
	}
	addr := proxy.socksListener.Addr().String()
	ctx, cancel := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	go func() { stopped <- proxy.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
		_ = proxy.Close()
	}()
	for _, tc := range []struct{ via, scheme string }{{"http", "http"}, {"http", "https"}, {"socks5", "https"}} {
		t.Run(tc.via+"-"+tc.scheme, func(t *testing.T) {
			reply := make(chan error, 1)
			go func() { reply <- userspaceDNSReply(dns) }()
			transport := &http.Transport{
				Proxy:             http.ProxyURL(&url.URL{Scheme: tc.via, Host: addr}),
				TLSClientConfig:   secure.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
				DisableKeepAlives: true,
			}
			defer transport.CloseIdleConnections()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.scheme+"://userspace.example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != 200 || !bytes.Equal(body, payload) {
				t.Fatalf("跨 MTU 传输失败: HTTP %d, %d 字节, %v", res.StatusCode, len(body), err)
			}
			if err := <-reply; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// 把内存网卡收到的 UDP 查询交给现有测试 DNS 应答器。
func userspaceDNSReply(conn net.PacketConn) error {
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	packet := make([]byte, 1536)
	n, remote, err := conn.ReadFrom(packet[2:])
	if err != nil {
		return err
	}
	server := proxyDNSAnswer(dnsAnswer)
	defer server.Close()
	binary.BigEndian.PutUint16(packet, uint16(n))
	if _, err = server.Write(packet[:n+2]); err != nil {
		return err
	}
	if _, err = io.ReadFull(server, packet[:2]); err != nil {
		return err
	}
	answer := make([]byte, binary.BigEndian.Uint16(packet))
	if _, err = io.ReadFull(server, answer); err != nil {
		return err
	}
	_, err = conn.WriteTo(answer, remote)
	return err
}
