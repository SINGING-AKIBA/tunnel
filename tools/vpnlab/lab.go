// Command vpnlab connects a short-lived Linux test server to a desktop.
// The public relay account stays on the desktop. Only the random per-run
// broker identity and the two public mapping addresses go to Actions.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

const loopback = "127.0.0.1"

func local(port int) string { return net.JoinHostPort(loopback, strconv.Itoa(port)) }

// Keep the handoff explicit. Never serialize the desktop client configuration.
type session struct {
	Host                             string
	TCP, UDP                         int
	Control, Panel, Endpoint, Framed int
	Token, Pin, Probe, Password      string
}

type lab struct {
	session         session
	broker          *server.Server
	publisher       *client.Client
	public, private *net.UDPConn
}

func (l *lab) Close() {
	if l.publisher != nil {
		l.publisher.Close()
	}
	if l.public != nil {
		l.public.Close()
	}
	if l.private != nil {
		l.private.Close()
	}
	if l.broker != nil {
		l.broker.Close()
	}
}

func tcpPorts(n int) ([]int, error) {
	ports := make([]int, n)
	for i := range ports {
		ln, err := net.Listen("tcp4", local(0))
		if err != nil {
			return nil, err
		}
		defer ln.Close()
		ports[i] = ln.Addr().(*net.TCPAddr).Port
	}
	return ports, nil
}

func udpLoopback() (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

func mapping(name, network string, port, remote int) *msg.ProxyConf {
	return &msg.ProxyConf{Name: name, Type: network, LocalIP: loopback, LocalPort: port, RemotePort: remote, Enabled: true}
}

func pinned(cfg config.ClientConfig) bool {
	pin, err := hex.DecodeString(cfg.WireGuardServerFingerprint)
	return err == nil && len(pin) == 32 && cfg.Token != "" && cfg.ServerAddr != "" && cfg.ServerPort > 0 && cfg.ServerPort <= 65535
}

// Launch a headless client with an empty store. Only the explicitly
// supplied mappings are active. No desktop profile is saved or reloaded.
func startClient(ctx context.Context, dir string, relay config.ClientConfig, proxies ...*msg.ProxyConf) (*client.Client, error) {
	if !pinned(relay) {
		return nil, errors.New("端口映射需要接入令牌及已核对的 TLS 指纹")
	}
	cfg := config.DefaultClientConfig()
	cfg.ServerAddr, cfg.ServerPort = relay.ServerAddr, relay.ServerPort
	cfg.Token, cfg.WireGuardServerFingerprint = relay.Token, relay.WireGuardServerFingerprint
	cfg.Proxies = proxies
	cfg.LogLevel = "error"
	store, err := config.NewStore(filepath.Join(dir, rand.Text()+".json"), func() config.ClientConfig { return cfg })
	if err != nil {
		return nil, err
	}
	cli := client.New(store)
	go cli.Run()
	timer := time.NewTicker(100 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			cli.Close()
			return nil, errors.New("连接或申请映射超时，请检查中转连通性、TLS 指纹和令牌")
		case <-timer.C:
			count := 0
			for _, p := range cli.ProxyStatuses() {
				if p.Error != "" {
					cli.Close()
					return nil, fmt.Errorf("%s 映射失败，请检查可用端口范围与配额", p.Type)
				}
				if p.Online && p.RemotePort > 0 {
					count++
				}
			}
			if count == len(proxies) {
				return cli, nil
			}
		}
	}
}

func openLab(ctx context.Context, dir string, relay config.ClientConfig) (l *lab, err error) {
	if !pinned(relay) {
		return nil, errors.New("当前客户端缺少接入令牌或 TLS 指纹，不能安全创建临时映射")
	}
	ports, err := tcpPorts(3)
	if err != nil {
		return nil, err
	}
	l = &lab{}
	defer func(owned *lab) {
		if err != nil {
			owned.Close()
		}
	}(l)
	if l.public, err = udpLoopback(); err != nil {
		return nil, err
	}
	if l.private, err = udpLoopback(); err != nil {
		return nil, err
	}
	s := &l.session
	s.Host, s.Control, s.Panel = relay.ServerAddr, ports[1], ports[2]
	s.Endpoint = l.private.LocalAddr().(*net.UDPAddr).Port
	spare, err := udpLoopback()
	if err != nil {
		return nil, err
	}
	s.Framed = spare.LocalAddr().(*net.UDPAddr).Port
	spare.Close()
	s.Token, s.Probe, s.Password = rand.Text(), rand.Text(), rand.Text()
	cfg := config.DefaultServerConfig()
	cfg.BindAddr, cfg.BindPort, cfg.Token = loopback, ports[0], s.Token
	cfg.AllowPorts = fmt.Sprintf("%d,%d,%d", s.Control, s.Panel, s.Framed)
	cfg.MaxPortsPerClient = 3
	cfg.ControlTLSCertPath = filepath.Join(dir, "broker.pem")
	cfg.ControlTLSKeyPath = filepath.Join(dir, "broker.key")
	cfg.WireGuardStatePath = ""
	cfg.LogLevel = "error"
	store, err := config.NewStore(filepath.Join(dir, rand.Text()+".json"), func() config.ServerConfig { return cfg })
	if err != nil {
		return nil, err
	}
	l.broker = server.New(store)
	s.Pin = l.broker.ControlTLSFingerprint()
	if s.Pin == "" {
		return nil, errors.New("创建本机会话证书失败")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- l.broker.Run() }()
	// The outer public TCP mapping reaches only the per-run broker. Its
	// downstream listeners are loopback-only and require the new token.
	tag := "ci-" + rand.Text()[:8]
	l.publisher, err = startClient(ctx, dir, relay,
		mapping(tag+"-tcp", "tcp", cfg.BindPort, 0),
		mapping(tag+"-udp", "udp", l.public.LocalAddr().(*net.UDPAddr).Port, 0))
	if err != nil {
		return nil, err
	}
	select {
	case <-stopped:
		return nil, errors.New("临时控制监听失败")
	default:
	}
	for _, p := range l.publisher.ProxyStatuses() {
		switch p.Type {
		case "tcp":
			s.TCP = p.RemotePort
		case "udp":
			s.UDP = p.RemotePort
		}
	}
	return l, nil
}
