//go:build windows || darwin

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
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

	ipc, allowed, err := nativePeerConfig(ctx, cfg)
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
	engine, err := startWireGuardEngine(tunnel, ipc)
	if err != nil {
		return err
	}

	restoreAddresses, err := configureNativeInterface(ctx, b.name, []string{cfg.Address4, cfg.Address6})
	if err != nil {
		engine.Close()
		return fmt.Errorf("configure native WireGuard addresses: %w", err)
	}
	restoreRoutes, err := configureNativeRoutes(b.name, allowed)
	if err != nil {
		_ = restoreAddresses()
		engine.Close()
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

	return parseNativePeerStats(ipc)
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

func nativeMTU(cfg ClientConfig) int {
	return defaultMTU
}

var _ ClientBackend = (*NativeClientBackend)(nil)
var _ StatsBackend = (*NativeClientBackend)(nil)
