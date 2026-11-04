package integration

import (
	"fmt"
	"net"
	"os"
	"os/exec"
		"strconv"
	"strings"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

func runWireGuardCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

func requireWireGuardCommand(t *testing.T, name string, args ...string) string {
	t.Helper()
	output, err := runWireGuardCommand(name, args...)
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, output)
	}
	return output
}

func wireGuardKeyPair(t *testing.T) (string, string) {
	t.Helper()
	privateKey := requireWireGuardCommand(t, "wg", "genkey")
	cmd := exec.Command("wg", "pubkey")
	cmd.Stdin = strings.NewReader(privateKey + "\n")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("wg pubkey failed: %v\n%s", err, output)
	}
	return privateKey, strings.TrimSpace(string(output))
}

func writeWireGuardKey(t *testing.T, key string) string {
	t.Helper()
	file, err := os.CreateTemp("", "tunnel-wireguard-*.key")
	if err != nil {
		t.Fatal(err)
	}
	path := file.Name()
	t.Cleanup(func() { _ = os.Remove(path) })
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if _, err := file.WriteString(key + "\n"); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func wireGuardHandshakeAt(t *testing.T, iface string) (bool, string) {
	t.Helper()
	output, err := runWireGuardCommand("wg", "show", iface, "latest-handshakes")
	if err != nil {
		t.Fatalf("读取 WireGuard 握手状态失败: %v\n%s", err, output)
	}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if timestamp, err := strconv.ParseInt(fields[1], 10, 64); err == nil && timestamp > 0 {
			return true, output
		}
	}
	return false, output
}

func TestWireGuardHandshakeThroughUDPTunnel(t *testing.T) {
	required := os.Getenv("TUNNEL_REQUIRE_WIREGUARD") == "1"
	skipOrFail := func(reason string) {
		if required {
			t.Fatal(reason)
		}
		t.Skip(reason)
	}
	for _, binary := range []string{"id", "ip", "wg", "ping"} {
		if _, err := exec.LookPath(binary); err != nil {
			skipOrFail(fmt.Sprintf("WireGuard integration prerequisite %q is unavailable: %v", binary, err))
		}
	}
	uid, err := exec.Command("id", "-u").Output()
	if err != nil || strings.TrimSpace(string(uid)) != "0" {
		skipOrFail("WireGuard integration test requires root and CAP_NET_ADMIN")
	}

	serverInterface := "wgtunsrv"
	clientInterface := "wgtuncli"
	if output, err := runWireGuardCommand("ip", "link", "add", "dev", serverInterface, "type", "wireguard"); err != nil {
		skipOrFail(fmt.Sprintf("cannot create WireGuard interface: %v\n%s", err, output))
	}
	t.Cleanup(func() { _, _ = runWireGuardCommand("ip", "link", "del", "dev", serverInterface) })
	if output, err := runWireGuardCommand("ip", "link", "add", "dev", clientInterface, "type", "wireguard"); err != nil {
		t.Fatalf("cannot create client WireGuard interface: %v\n%s", err, output)
	}
	t.Cleanup(func() { _, _ = runWireGuardCommand("ip", "link", "del", "dev", clientInterface) })

	serverPrivate, serverPublic := wireGuardKeyPair(t)
	clientPrivate, clientPublic := wireGuardKeyPair(t)
	// 密钥文件直接创建在系统临时目录，限制为当前用户可读。
	serverKeyPath := writeWireGuardKey(t, serverPrivate)
	clientKeyPath := writeWireGuardKey(t, clientPrivate)

	localPort := freeUDPRemotePort(t)
	remotePort := freeUDPRemotePort(t)
	for remotePort == localPort {
		remotePort = freeUDPRemotePort(t)
	}
	if output, err := runWireGuardCommand("wg", "set", serverInterface,
		"private-key", serverKeyPath,
		"listen-port", strconv.Itoa(localPort),
		"peer", clientPublic,
		"allowed-ips", "10.250.0.2/32"); err != nil {
		linkInfo, _ := runWireGuardCommand("ip", "-details", "link", "show", "dev", serverInterface)
		interfaceInfo, _ := runWireGuardCommand("wg", "show", "interfaces")
		t.Fatalf("配置 WireGuard 服务端失败: %v; 输出=%q; 链路=%q; WireGuard 接口=%q", err, output, linkInfo, interfaceInfo)
	}
	requireWireGuardCommand(t, "ip", "link", "set", "up", "dev", serverInterface)

	bindPort := freePort(t)
	token := "wireguard-udp-integration-token"
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
		AllowPorts: strconv.Itoa(remotePort),
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	t.Cleanup(srv.Close)
	waitListen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error",
		Proxies: []*msg.ProxyConf{{
			Name: "wireguard", AppProtocol: "wireguard", Type: "udp",
			LocalIP: "127.0.0.2", LocalPort: localPort,
			RemotePort: remotePort, Enabled: true,
		}},
	})
	cli := client.New(cliStore)
	go cli.Run()
	t.Cleanup(cli.Close)
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, "wireguard", 10*time.Second)

	requireWireGuardCommand(t, "wg", "set", clientInterface,
		"private-key", clientKeyPath,
		"peer", serverPublic,
		"endpoint", net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort)),
		"allowed-ips", "10.250.0.1/32",
		"persistent-keepalive", "1")
	requireWireGuardCommand(t, "ip", "link", "set", "up", "dev", clientInterface)
	requireWireGuardCommand(t, "ip", "addr", "add", "10.250.0.2/32", "dev", clientInterface)
	requireWireGuardCommand(t, "ip", "route", "add", "10.250.0.1/32", "dev", clientInterface)
	// 发送一个普通内层 IP 包触发 Noise 握手；目标无需回包，握手时间戳即可证明双向密钥协商成功。
	_, _ = runWireGuardCommand("ping", "-I", clientInterface, "-c", "1", "-W", "2", "10.250.0.1")

	deadline := time.Now().Add(15 * time.Second)
	var clientState, serverState string
	for time.Now().Before(deadline) {
		clientReady, clientStateNow := wireGuardHandshakeAt(t, clientInterface)
		serverReady, serverStateNow := wireGuardHandshakeAt(t, serverInterface)
		clientState, serverState = clientStateNow, serverStateNow
		if clientReady && serverReady {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("WireGuard 握手未能通过 UDP 隧道完成；client=%q server=%q", clientState, serverState)
}
