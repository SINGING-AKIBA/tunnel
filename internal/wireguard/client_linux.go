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
	mu        sync.Mutex
	client    *wgctrl.Client
	name      string
	created   bool
	connected bool
	closed    bool
	linkWasUp bool
	addresses []*netlink.Addr
	routes    []*netlink.Route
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
	if b.connected {
		return nil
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
	// Default prefixes are configured in WireGuard's peer AllowedIPs but are
	// installed by the selected network policy (global or app-proxy) layer.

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
	b.linkWasUp = link.Attrs().Flags&net.FlagUp != 0
	addedAddresses := make([]*netlink.Addr, 0, 2)
	addedRoutes := make([]*netlink.Route, 0, len(allowed))
	cleanup := func() {
		for i := len(addedRoutes) - 1; i >= 0; i-- {
			_ = netlink.RouteDel(addedRoutes[i])
		}
		for i := len(addedAddresses) - 1; i >= 0; i-- {
			_ = netlink.AddrDel(link, addedAddresses[i])
		}
		if b.created {
			_ = netlink.LinkDel(link)
			b.created = false
		} else if !b.linkWasUp {
			_ = netlink.LinkSetDown(link)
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
		if err := netlink.AddrAdd(link, address); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				continue
			}
			cleanup()
			return fmt.Errorf("add client tunnel address %q: %w", value, err)
		}
		addedAddresses = append(addedAddresses, address)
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

	for _, network := range allowed {
		ones, _ := network.Mask.Size()
		if ones == 0 {
			continue
		}
		route := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       &net.IPNet{IP: network.IP, Mask: network.Mask},
			Scope:     netlink.SCOPE_LINK,
		}
		if err := netlink.RouteAdd(route); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				existing, lookupErr := netlink.RouteGet(network.IP)
				if lookupErr == nil && routeUsesLink(existing, link.Attrs().Index) {
					continue
				}
				cleanup()
				return fmt.Errorf("route to WireGuard allowed ip %s already exists outside interface %q", network.String(), b.name)
			}
			cleanup()
			return fmt.Errorf("add route for WireGuard allowed ip %s: %w", network.String(), err)
		}
		addedRoutes = append(addedRoutes, route)
	}

	b.addresses = addedAddresses
	b.routes = addedRoutes
	b.connected = true
	return nil
}

func routeUsesLink(routes []netlink.Route, linkIndex int) bool {
	for _, route := range routes {
		if route.LinkIndex == linkIndex {
			return true
		}
	}
	return false
}

func (b *LinuxClientBackend) InterfaceName() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.name
}

func (b *LinuxClientBackend) PeerStats() ([]PeerStats, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrClientClosed
	}
	device, err := b.client.Device(b.name)
	if err != nil {
		return nil, fmt.Errorf("read WireGuard client device %q: %w", b.name, err)
	}
	stats := make([]PeerStats, 0, len(device.Peers))
	for _, peer := range device.Peers {
		stats = append(stats, PeerStats{
			PublicKey:     peer.PublicKey.String(),
			LastHandshake: peer.LastHandshakeTime,
			ReceiveBytes:  uint64(maxInt64(peer.ReceiveBytes)),
			TransmitBytes: uint64(maxInt64(peer.TransmitBytes)),
		})
	}
	return stats, nil
}

func (b *LinuxClientBackend) Disconnect(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClientClosed
	}
	return b.disconnectLocked(ctx)
}

func (b *LinuxClientBackend) disconnectLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !b.connected && !b.created && len(b.routes) == 0 && len(b.addresses) == 0 {
		return nil
	}
	var firstErr error
	if b.connected {
		if err := b.client.ConfigureDevice(b.name, wgtypes.Config{Peers: nil, ReplacePeers: true}); err != nil &&
			!errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENODEV) {
			firstErr = fmt.Errorf("clear wireguard client peers: %w", err)
		}
	}
	link, linkErr := netlink.LinkByName(b.name)
	if linkErr == nil {
		for i := len(b.routes) - 1; i >= 0; i-- {
			if err := netlink.RouteDel(b.routes[i]); err != nil &&
				!errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ESRCH) && firstErr == nil {
				firstErr = fmt.Errorf("remove WireGuard client route: %w", err)
			}
		}
		for i := len(b.addresses) - 1; i >= 0; i-- {
			if err := netlink.AddrDel(link, b.addresses[i]); err != nil &&
				!errors.Is(err, syscall.EADDRNOTAVAIL) && firstErr == nil {
				firstErr = fmt.Errorf("remove WireGuard client address: %w", err)
			}
		}
		if b.created {
			if err := netlink.LinkDel(link); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("remove wireguard client interface: %w", err)
			}
			b.created = false
		} else if !b.linkWasUp {
			if err := netlink.LinkSetDown(link); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("restore wireguard client interface state: %w", err)
			}
		}
	} else if !isMissingLink(linkErr) && firstErr == nil {
		firstErr = linkErr
	}
	b.routes = nil
	b.addresses = nil
	b.connected = false
	return firstErr
}

func (b *LinuxClientBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	var firstErr error
	if err := b.disconnectLocked(context.Background()); err != nil {
		firstErr = err
	}
	b.closed = true
	if err := b.client.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func parseAllowedNetworks(values []string) ([]net.IPNet, error) {
	allowed := make([]net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("parse client allowed ip %q: %w", value, err)
		}
		_, bits := network.Mask.Size()
		if bits != 32 && bits != 128 {
			return nil, fmt.Errorf("unsupported address family for allowed ip %q", value)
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
var _ StatsBackend = (*LinuxClientBackend)(nil)
