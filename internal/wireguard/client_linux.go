//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// LinuxClientBackend configures a Linux kernel WireGuard client interface.
type LinuxClientBackend struct {
	mu      sync.Mutex
	client  *wgctrl.Client
	name    string
	created bool
	closed  bool
}

func NewLinuxClientBackend(interfaceName string) (*LinuxClientBackend, error) {
	name := strings.TrimSpace(interfaceName)
	if name == "" {
		return nil, errors.New("wireguard client interface name is required")
	}
	if strings.ContainsAny(name, " /\\\t\r\n") {
		return nil, fmt.Errorf("invalid wireguard client interface name %q", name)
	}
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wireguard control client: %w", err)
	}
	return &LinuxClientBackend{client: client, name: name}, nil
}

func (b *LinuxClientBackend) Connect(ctx context.Context, cfg ClientConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClientClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	privateKey, err := wgtypes.ParseKey(strings.TrimSpace(cfg.PrivateKey))
	if err != nil {
		return fmt.Errorf("parse client private key: %w", err)
	}
	serverKey, err := wgtypes.ParseKey(strings.TrimSpace(cfg.ServerKey))
	if err != nil {
		return fmt.Errorf("parse server public key: %w", err)
	}
	endpoint, err := net.ResolveUDPAddr("udp", strings.TrimSpace(cfg.Endpoint))
	if err != nil {
		return fmt.Errorf("resolve wireguard endpoint: %w", err)
	}
	allowed, err := parseAllowedNetworks(cfg.AllowedIPs)
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(b.name)
	if err != nil {
		if !isMissingLink(err) {
			return fmt.Errorf("inspect wireguard client interface %q: %w", b.name, err)
		}
		link = &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: b.name}}
		if err := netlink.LinkAdd(link); err != nil {
			return fmt.Errorf("create wireguard client interface %q: %w", b.name, err)
		}
		b.created = true
	}
	cleanup := func() {
		if b.created {
			_ = netlink.LinkDel(link)
			b.created = false
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		cleanup()
		return fmt.Errorf("bring wireguard client interface %q up: %w", b.name, err)
	}
	for _, value := range []string{cfg.Address4, cfg.Address6} {
		if strings.TrimSpace(value) == "" {
			continue
		}
		address, err := parseLinkAddress(value)
		if err != nil {
			cleanup()
			return err
		}
		if err := netlink.AddrAdd(link, address); err != nil && !errors.Is(err, syscall.EEXIST) {
			cleanup()
			return fmt.Errorf("add client tunnel address %q: %w", value, err)
		}
	}
	listenPort := cfg.ListenPort
	deviceConfig := wgtypes.Config{
		PrivateKey: &privateKey,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:         serverKey,
			Endpoint:          endpoint,
			AllowedIPs:        allowed,
			ReplaceAllowedIPs: true,
		}},
		ReplacePeers: true,
	}
	if listenPort != 0 {
		if listenPort < 1 || listenPort > 65535 {
			cleanup()
			return fmt.Errorf("wireguard client listen port %d is outside 1-65535", listenPort)
		}
		deviceConfig.ListenPort = &listenPort
	}
	if cfg.Keepalive > 0 {
		deviceConfig.Peers[0].PersistentKeepaliveInterval = &cfg.Keepalive
	}
	if err := b.client.ConfigureDevice(b.name, deviceConfig); err != nil {
		cleanup()
		return fmt.Errorf("configure wireguard client %q: %w", b.name, err)
	}
	return nil
}

func (b *LinuxClientBackend) Disconnect(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClientClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.client.ConfigureDevice(b.name, wgtypes.Config{Peers: nil, ReplacePeers: true}); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear wireguard client peers: %w", err)
	}
	link, err := netlink.LinkByName(b.name)
	if err == nil {
		if b.created {
			if err := netlink.LinkDel(link); err != nil {
				return fmt.Errorf("remove wireguard client interface: %w", err)
			}
			b.created = false
		} else if err := netlink.LinkSetDown(link); err != nil {
			return fmt.Errorf("bring wireguard client interface down: %w", err)
		}
	} else if !isMissingLink(err) {
		return err
	}
	return nil
}

func (b *LinuxClientBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	clientErr := b.client.Close()
	if b.created {
		if link, err := netlink.LinkByName(b.name); err == nil {
			if err := netlink.LinkDel(link); err != nil && clientErr == nil {
				clientErr = err
			}
		}
		b.created = false
	}
	return clientErr
}

func parseAllowedNetworks(values []string) ([]net.IPNet, error) {
	allowed := make([]net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("parse client allowed ip %q: %w", value, err)
		}
		allowed = append(allowed, *network)
	}
	if len(allowed) == 0 {
		return nil, errors.New("at least one client allowed ip is required")
	}
	return allowed, nil
}

func parseLinkAddress(value string) (*netlink.Addr, error) {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil {
		return nil, fmt.Errorf("parse client tunnel address %q: %w", value, err)
	}
	return &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: network.Mask}}, nil
}

func isMissingLink(err error) bool {
	var missing netlink.LinkNotFoundError
	return errors.As(err, &missing) || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.ENOENT)
}

var _ ClientBackend = (*LinuxClientBackend)(nil)
