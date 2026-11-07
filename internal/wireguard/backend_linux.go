//go:build linux

package wireguard

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// LinuxBackend 使用 WireGuard 官方 wgctrl 库通过 netlink 配置 Linux 内核接口。
// 接口的创建、地址和路由由部署层负责；此组件只管理私钥、监听端口和 peer。
type LinuxBackend struct {
	mu       sync.Mutex
	client   *wgctrl.Client
	name     string
	closed   bool
	base     wgtypes.Config
}

func NewBackend(cfg BackendConfig) (Backend, error) {
	name := strings.TrimSpace(cfg.InterfaceName)
	if name == "" {
		return nil, ErrBackendUnavailable
	}
	if strings.ContainsAny(name, " /\\\t\r\n") {
		return nil, fmt.Errorf("invalid wireguard interface name %q", name)
	}
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wireguard control client: %w", err)
	}
	backend := &LinuxBackend{client: client, name: name}
	if cfg.PrivateKeyPath != "" {
		data, err := os.ReadFile(cfg.PrivateKeyPath)
		if err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("read wireguard private key: %w", err)
		}
		key, err := wgtypes.ParseKey(strings.TrimSpace(string(data)))
		if err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("parse wireguard private key: %w", err)
		}
		backend.base.PrivateKey = &key
	}
	if cfg.ListenPort != 0 {
		if cfg.ListenPort < 1 || cfg.ListenPort > 65535 {
			_ = client.Close()
			return nil, fmt.Errorf("wireguard listen port %d is outside 1-65535", cfg.ListenPort)
		}
		backend.base.ListenPort = &cfg.ListenPort
	}
	if _, err := client.Device(name); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("wireguard interface %q is unavailable: %w", name, err)
	}
	if backend.base.PrivateKey != nil || backend.base.ListenPort != nil {
		if err := client.ConfigureDevice(name, backend.base); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("configure wireguard interface %q: %w", name, err)
		}
	}
	return backend, nil
}

func (b *LinuxBackend) Sync(state State) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("wireguard backend is closed")
	}
	peers := make([]wgtypes.PeerConfig, 0, len(state.Devices))
	for _, device := range state.Devices {
		if !device.Enabled || device.RevokedAt != nil {
			continue
		}
		key, err := wgtypes.ParseKey(device.PublicKey)
		if err != nil {
			return fmt.Errorf("parse public key for device %q: %w", device.ID, err)
		}
		allowed := make([]net.IPNet, 0, len(device.AllowedIPs))
		for _, value := range device.AllowedIPs {
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				return fmt.Errorf("parse allowed ip %q for device %q: %w", value, device.ID, err)
			}
			allowed = append(allowed, *network)
		}
		peers = append(peers, wgtypes.PeerConfig{
			PublicKey:         key,
			ReplaceAllowedIPs: true,
			AllowedIPs:        allowed,
		})
	}
	if err := b.client.ConfigureDevice(b.name, wgtypes.Config{
		Peers:       peers,
		ReplacePeers: true,
	}); err != nil {
		return fmt.Errorf("sync wireguard peers on %q: %w", b.name, err)
	}
	return nil
}

func (b *LinuxBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	return b.client.Close()
}

var _ Backend = (*LinuxBackend)(nil)

var _ = time.Time{}
