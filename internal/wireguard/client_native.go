//go:build windows || darwin

package wireguard

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// NativeClientBackend uses the official wireguard-go userspace engine with the
// platform TUN implementation: Wintun on Windows and utun on macOS.
//
// Route, DNS, and kill-switch policy remain separate layers. This backend only
// owns the encrypted WireGuard device and its tunnel addresses.
type NativeClientBackend struct {
	mu      sync.Mutex
	name    string
	tun     tun.Device
	device  *device.Device
	restore func() error
	closed  bool
}

func NewNativeClientBackend(interfaceName string) (*NativeClientBackend, error) {
	name := strings.TrimSpace(interfaceName)
	if name == "" {
		name = nativeDefaultInterfaceName()
	}
	if strings.ContainsAny(name, " /\\\t\r\n") {
		return nil, fmt.Errorf("invalid native wireguard interface name %q", name)
	}
	return &NativeClientBackend{name: name}, nil
}

func (b *NativeClientBackend) Connect(ctx context.Context, cfg ClientConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClientClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.device != nil {
		return nil
	}

	privateKey, err := wgtypes.ParseKey(strings.TrimSpace(cfg.PrivateKey))
	if err != nil {
		return fmt.Errorf("parse client private key: %w", err)
	}
	serverKey, err := wgtypes.ParseKey(strings.TrimSpace(cfg.ServerKey))
	if err != nil {
		return fmt.Errorf("parse server public key: %w", err)
	}
	if _, err := net.ResolveUDPAddr("udp", strings.TrimSpace(cfg.Endpoint)); err != nil {
		return fmt.Errorf("resolve wireguard endpoint: %w", err)
	}
	allowed, err := nativeAllowedPrefixes(cfg.AllowedIPs)
	if err != nil {
		return err
	}

	tunnel, err := tun.CreateTUN(b.name, nativeMTU(cfg))
	if err != nil {
		return fmt.Errorf("create native TUN %q: %w", b.name, err)
	}
	actualName, err := tunnel.Name()
	if err != nil {
		_ = tunnel.Close()
		return fmt.Errorf("read native TUN interface name: %w", err)
	}
	if strings.TrimSpace(actualName) == "" {
		_ = tunnel.Close()
		return errors.New("native TUN returned an empty interface name")
	}
	b.name = actualName
	engine := device.NewDevice(tunnel, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "tunnel-wireguard: "))
	if err := engine.Up(); err != nil {
		tunnel.Close()
		return fmt.Errorf("start native WireGuard device: %w", err)
	}
	cleanup := func() {
		engine.Close()
	}

	config := strings.Builder{}
	config.WriteString("private_key=")
	config.WriteString(hex.EncodeToString(privateKey[:]))
	config.WriteByte('\n')
	if cfg.ListenPort > 0 {
		config.WriteString("listen_port=")
		config.WriteString(strconv.Itoa(cfg.ListenPort))
		config.WriteByte('\n')
	}
	config.WriteString("replace_peers=true\n")
	config.WriteString("public_key=")
	config.WriteString(hex.EncodeToString(serverKey[:]))
	config.WriteByte('\n')
	config.WriteString("endpoint=")
	config.WriteString(strings.TrimSpace(cfg.Endpoint))
	config.WriteByte('\n')
	config.WriteString("replace_allowed_ips=true\n")
	for _, prefix := range allowed {
		config.WriteString("allowed_ip=")
		config.WriteString(prefix.String())
		config.WriteByte('\n')
	}
	if cfg.Keepalive > 0 {
		seconds := int(cfg.Keepalive / time.Second)
		if seconds < 1 {
			seconds = 1
		}
		config.WriteString("persistent_keepalive_interval=")
		config.WriteString(strconv.Itoa(seconds))
		config.WriteByte('\n')
	}
	config.WriteByte('\n')
	if err := engine.IpcSet(config.String()); err != nil {
		cleanup()
		return fmt.Errorf("configure native WireGuard device: %w", err)
	}

	restoreAddresses, err := configureNativeInterface(b.name, []string{cfg.Address4, cfg.Address6})
	if err != nil {
		cleanup()
		return fmt.Errorf("configure native WireGuard addresses: %w", err)
	}
	restoreRoutes, err := configureNativeRoutes(b.name, allowed)
	if err != nil {
		_ = restoreAddresses()
		cleanup()
		return fmt.Errorf("configure native WireGuard routes: %w", err)
	}
	b.tun = tunnel
	b.device = engine
	b.restore = func() error {
		var firstErr error
		if err := restoreRoutes(); err != nil {
			firstErr = err
		}
		if err := restoreAddresses(); err != nil && firstErr == nil {
			firstErr = err
		}
		return firstErr
	}
	return nil
}

func (b *NativeClientBackend) InterfaceName() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.name
}

func (b *NativeClientBackend) PeerStats() ([]PeerStats, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrClientClosed
	}
	if b.device == nil {
		return nil, errors.New("native WireGuard device is not connected")
	}
	ipc, err := b.device.IpcGet()
	if err != nil {
		return nil, fmt.Errorf("read native WireGuard peer statistics: %w", err)
	}

	stats := make([]PeerStats, 0, 1)
	var current *PeerStats
	var handshakeSeconds int64
	var handshakeNanos int64
	flush := func() {
		if current == nil {
			return
		}
		if handshakeSeconds > 0 || handshakeNanos > 0 {
			current.LastHandshake = time.Unix(handshakeSeconds, handshakeNanos)
		}
		stats = append(stats, *current)
		current = nil
		handshakeSeconds = 0
		handshakeNanos = 0
	}
	for _, line := range strings.Split(ipc, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			flush()
			decoded, err := hex.DecodeString(value)
			if err != nil || len(decoded) != 32 {
				return nil, fmt.Errorf("parse native WireGuard peer public key")
			}
			var publicKey wgtypes.Key
			copy(publicKey[:], decoded)
			current = &PeerStats{PublicKey: publicKey.String()}
		case "latest_handshake_time_sec":
			handshakeSeconds, _ = strconv.ParseInt(value, 10, 64)
		case "latest_handshake_time_nsec":
			handshakeNanos, _ = strconv.ParseInt(value, 10, 64)
		case "rx_bytes":
			if current != nil {
				current.ReceiveBytes, _ = strconv.ParseUint(value, 10, 64)
			}
		case "tx_bytes":
			if current != nil {
				current.TransmitBytes, _ = strconv.ParseUint(value, 10, 64)
			}
		}
	}
	flush()
	return stats, nil
}

func (b *NativeClientBackend) Disconnect(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClientClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.device == nil {
		return nil
	}
	var firstErr error
	if b.restore != nil {
		if err := b.restore(); err != nil {
			firstErr = fmt.Errorf("restore native WireGuard addresses: %w", err)
		}
	}
	b.device.Close()
	b.device = nil
	b.tun = nil
	b.restore = nil
	return firstErr
}

func (b *NativeClientBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.restore != nil {
		_ = b.restore()
	}
	if b.device != nil {
		b.device.Close()
	}
	b.device = nil
	b.tun = nil
	b.restore = nil
	return nil
}

func nativeAllowedPrefixes(values []string) ([]netip.Prefix, error) {
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("parse native client allowed ip %q: %w", value, err)
		}
		result = append(result, prefix)
	}
	if len(result) == 0 {
		return nil, errors.New("at least one native client allowed ip is required")
	}
	return result, nil
}

func nativeMTU(cfg ClientConfig) int {
	const defaultMTU = 1420
	return defaultMTU
}

var _ ClientBackend = (*NativeClientBackend)(nil)
var _ StatsBackend = (*NativeClientBackend)(nil)
