// Package wireguard 提供 Tunnel WireGuard 控制面的状态模型和地址分配器。
package wireguard

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound       = errors.New("wireguard device not found")
	ErrDuplicate      = errors.New("wireguard device already exists")
	ErrAddressExhaust = errors.New("wireguard address pool exhausted")
	ErrInvalidKey     = errors.New("invalid wireguard public key")
	ErrInvalidAllowed = errors.New("invalid allowed ips")
	ErrRevoked        = errors.New("wireguard device is revoked")
	ErrQuotaExceeded  = errors.New("wireguard user quota exceeded")
)

type Device struct {
	ID            string
	UserID        string
	PublicKey     string
	Address4      string
	Address6      string
	AllowedIPs    []string
	Enabled       bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
	RevokedAt     *time.Time
	LastHandshake time.Time
	ReceiveBytes  uint64
	TransmitBytes uint64
}

type UserQuota struct {
	MaxDevices       int    `json:"maxDevices,omitempty"`
	MaxReceiveBytes  uint64 `json:"maxReceiveBytes,omitempty"`
	MaxTransmitBytes uint64 `json:"maxTransmitBytes,omitempty"`
}

type State struct {
	Devices    map[string]Device
	UserQuotas map[string]UserQuota
	Audit      []AuditEvent
	UpdatedAt  time.Time
}

type AuditEvent struct {
	Time     time.Time
	Action   string
	DeviceID string
	UserID   string
	Success  bool
	Reason   string
}

type Registry struct {
	mu    sync.RWMutex
	path  string
	state State
	v4    *addressPool
	v6    *addressPool
}

func NewRegistry(path, network4, network6 string) (*Registry, error) {
	r := &Registry{
		path:  path,
		state: State{Devices: map[string]Device{}, UserQuotas: map[string]UserQuota{}},
	}
	var err error
	if network4 != "" {
		r.v4, err = newAddressPool(network4, 4)
		if err != nil {
			return nil, fmt.Errorf("parse IPv4 pool: %w", err)
		}
	}
	if network6 != "" {
		r.v6, err = newAddressPool(network6, 16)
		if err != nil {
			return nil, fmt.Errorf("parse IPv6 pool: %w", err)
		}
	}
	if path != "" {
		if err := r.load(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *Registry) CreateDevice(userID, deviceID, publicKey string) (Device, error) {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(deviceID) == "" {
		return Device{}, errors.New("user id and device id are required")
	}
	if err := validatePublicKey(publicKey); err != nil {
		return Device{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.state.Devices[deviceID]; ok {
		r.auditLocked("create", deviceID, userID, false, "duplicate device id")
		return Device{}, ErrDuplicate
	}
	if quota, ok := r.state.UserQuotas[userID]; ok && quota.MaxDevices > 0 {
		count := 0
		for _, existing := range r.state.Devices {
			if existing.UserID == userID && existing.RevokedAt == nil {
				count++
			}
		}
		if count >= quota.MaxDevices {
			r.auditLocked("create", deviceID, userID, false, ErrQuotaExceeded.Error())
			return Device{}, ErrQuotaExceeded
		}
	}
	for _, device := range r.state.Devices {
		if device.PublicKey == publicKey {
			r.auditLocked("create", deviceID, userID, false, "duplicate public key")
			return Device{}, ErrDuplicate
		}
	}
	address4, address6, err := r.allocateLocked(deviceID)
	if err != nil {
		r.auditLocked("create", deviceID, userID, false, err.Error())
		return Device{}, err
	}
	now := time.Now().UTC()
	device := Device{
		ID: deviceID, UserID: userID, PublicKey: publicKey,
		Address4: address4, Address6: address6,
		AllowedIPs: allowedIPs(address4, address6),
		Enabled:    true, CreatedAt: now, UpdatedAt: now,
	}
	r.state.Devices[deviceID] = device
	r.auditLocked("create", deviceID, userID, true, "")
	if err := r.saveLocked(); err != nil {
		delete(r.state.Devices, deviceID)
		r.releaseLocked(device)
		return Device{}, err
	}
	return cloneDevice(device), nil
}

func (r *Registry) SetEnabled(deviceID string, enabled bool) (Device, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	device, ok := r.state.Devices[deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	if device.RevokedAt != nil {
		return Device{}, ErrRevoked
	}
	device.Enabled = enabled
	device.UpdatedAt = time.Now().UTC()
	r.state.Devices[deviceID] = device
	action := "disable"
	if enabled {
		action = "enable"
	}
	r.auditLocked(action, deviceID, device.UserID, true, "")
	if err := r.saveLocked(); err != nil {
		return Device{}, err
	}
	return cloneDevice(device), nil
}

func (r *Registry) RotateKey(deviceID, publicKey string) (Device, error) {
	if err := validatePublicKey(publicKey); err != nil {
		return Device{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	device, ok := r.state.Devices[deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	if device.RevokedAt != nil {
		return Device{}, ErrRevoked
	}
	for id, existing := range r.state.Devices {
		if id != deviceID && existing.PublicKey == publicKey {
			r.auditLocked("rotate-key", deviceID, device.UserID, false, "duplicate public key")
			return Device{}, ErrDuplicate
		}
	}
	previous := device.PublicKey
	device.PublicKey = publicKey
	device.UpdatedAt = time.Now().UTC()
	r.state.Devices[deviceID] = device
	r.auditLocked("rotate-key", deviceID, device.UserID, true, "")
	if err := r.saveLocked(); err != nil {
		device.PublicKey = previous
		r.state.Devices[deviceID] = device
		return Device{}, err
	}
	return cloneDevice(device), nil
}

func (r *Registry) Revoke(deviceID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	device, ok := r.state.Devices[deviceID]
	if !ok {
		return ErrNotFound
	}
	if device.RevokedAt != nil {
		return nil
	}
	now := time.Now().UTC()
	device.Enabled = false
	device.RevokedAt = &now
	device.UpdatedAt = now
	r.state.Devices[deviceID] = device
	r.releaseLocked(device)
	r.auditLocked("revoke", deviceID, device.UserID, true, "")
	return r.saveLocked()
}

func (r *Registry) Get(deviceID string) (Device, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	device, ok := r.state.Devices[deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	return cloneDevice(device), nil
}

func (r *Registry) SetQuota(userID string, quota UserQuota) error {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return errors.New("user id is required")
	}
	if quota.MaxDevices < 0 {
		return errors.New("max devices cannot be negative")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	previous, existed := r.state.UserQuotas[userID]
	r.state.UserQuotas[userID] = quota
	r.auditLocked("quota", "", userID, true, "")
	if err := r.saveLocked(); err != nil {
		if existed {
			r.state.UserQuotas[userID] = previous
		} else {
			delete(r.state.UserQuotas, userID)
		}
		return err
	}
	return nil
}

func (r *Registry) GetQuota(userID string) (UserQuota, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	quota, ok := r.state.UserQuotas[userID]
	return quota, ok
}

func (r *Registry) ListQuotas() map[string]UserQuota {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make(map[string]UserQuota, len(r.state.UserQuotas))
	for userID, quota := range r.state.UserQuotas {
		result[userID] = quota
	}
	return result
}

func (r *Registry) List() []Device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]Device, 0, len(r.state.Devices))
	for _, device := range r.state.Devices {
		result = append(result, cloneDevice(device))
	}
	return result
}

func (r *Registry) RecordHandshake(deviceID string, at time.Time, rx, tx uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.recordHandshakeLocked(deviceID, at, rx, tx)
}

func (r *Registry) RecordPeerStats(publicKey string, at time.Time, rx, tx uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for deviceID, device := range r.state.Devices {
		if device.PublicKey == publicKey {
			return r.recordHandshakeLocked(deviceID, at, rx, tx)
		}
	}
	return ErrNotFound
}

func (r *Registry) recordHandshakeLocked(deviceID string, at time.Time, rx, tx uint64) error {
	device, ok := r.state.Devices[deviceID]
	if !ok {
		return ErrNotFound
	}
	if device.RevokedAt != nil {
		return ErrRevoked
	}
	if quota, ok := r.state.UserQuotas[device.UserID]; ok {
		if quota.MaxReceiveBytes > 0 && rx > quota.MaxReceiveBytes {
			r.auditLocked("handshake", deviceID, device.UserID, false, ErrQuotaExceeded.Error())
			if saveErr := r.saveLocked(); saveErr != nil {
				return saveErr
			}
			return ErrQuotaExceeded
		}
		if quota.MaxTransmitBytes > 0 && tx > quota.MaxTransmitBytes {
			r.auditLocked("handshake", deviceID, device.UserID, false, ErrQuotaExceeded.Error())
			if saveErr := r.saveLocked(); saveErr != nil {
				return saveErr
			}
			return ErrQuotaExceeded
		}
	}
	device.LastHandshake = at.UTC()
	device.ReceiveBytes = rx
	device.TransmitBytes = tx
	device.UpdatedAt = time.Now().UTC()
	r.state.Devices[deviceID] = device
	return r.saveLocked()
}

func (r *Registry) Snapshot() State {
	r.mu.RLock()
	defer r.mu.RUnlock()
	snapshot := State{
		Devices:    make(map[string]Device, len(r.state.Devices)),
		UserQuotas: make(map[string]UserQuota, len(r.state.UserQuotas)),
		UpdatedAt:  r.state.UpdatedAt,
	}
	for id, device := range r.state.Devices {
		snapshot.Devices[id] = cloneDevice(device)
	}
	for userID, quota := range r.state.UserQuotas {
		snapshot.UserQuotas[userID] = quota
	}
	snapshot.Audit = append([]AuditEvent(nil), r.state.Audit...)
	return snapshot
}

func (r *Registry) allocateLocked(deviceID string) (string, string, error) {
	var address4, address6 string
	if r.v4 != nil {
		address4 = r.v4.allocate(deviceID)
		if address4 == "" {
			return "", "", ErrAddressExhaust
		}
	}
	if r.v6 != nil {
		address6 = r.v6.allocate(deviceID)
		if address6 == "" {
			if address4 != "" {
				r.v4.release(address4)
			}
			return "", "", ErrAddressExhaust
		}
	}
	if address4 == "" && address6 == "" {
		return "", "", errors.New("at least one address pool is required")
	}
	return address4, address6, nil
}

func (r *Registry) releaseLocked(device Device) {
	if r.v4 != nil && device.Address4 != "" {
		r.v4.release(device.Address4)
	}
	if r.v6 != nil && device.Address6 != "" {
		r.v6.release(device.Address6)
	}
}

func (r *Registry) auditLocked(action, deviceID, userID string, success bool, reason string) {
	r.state.Audit = append(r.state.Audit, AuditEvent{
		Time: time.Now().UTC(), Action: action, DeviceID: deviceID,
		UserID: userID, Success: success, Reason: reason,
	})
	if len(r.state.Audit) > 1000 {
		r.state.Audit = r.state.Audit[len(r.state.Audit)-1000:]
	}
	r.state.UpdatedAt = time.Now().UTC()
}

func (r *Registry) load() error {
	data, err := os.ReadFile(r.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("decode wireguard state: %w", err)
	}
	if state.Devices == nil {
		state.Devices = map[string]Device{}
	}
	if state.UserQuotas == nil {
		state.UserQuotas = map[string]UserQuota{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state = state
	for id, device := range state.Devices {
		if device.RevokedAt == nil {
			if r.v4 != nil && device.Address4 != "" && !r.v4.claim(device.Address4, id) {
				return fmt.Errorf("duplicate IPv4 address %q", device.Address4)
			}
			if r.v6 != nil && device.Address6 != "" && !r.v6.claim(device.Address6, id) {
				return fmt.Errorf("duplicate IPv6 address %q", device.Address6)
			}
		}
	}
	return nil
}

func (r *Registry) saveLocked() error {
	if r.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(r.state, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, filepath.Base(r.path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

func validatePublicKey(value string) error {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return ErrInvalidKey
	}
	return nil
}

func allowedIPs(address4, address6 string) []string {
	result := make([]string, 0, 2)
	if address4 != "" {
		result = append(result, address4+"/32")
	}
	if address6 != "" {
		result = append(result, address6+"/128")
	}
	return result
}

func cloneDevice(device Device) Device {
	device.AllowedIPs = append([]string(nil), device.AllowedIPs...)
	return device
}

type addressPool struct {
	network *net.IPNet
	used    map[string]string
	next    net.IP
	bits    int
}

func newAddressPool(cidr string, bits int) (*addressPool, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	if (bits == 4 && ip.To4() == nil) || (bits == 16 && ip.To4() != nil) {
		return nil, errors.New("address family mismatch")
	}
	network.IP = ip
	return &addressPool{
		network: network, used: map[string]string{},
		next: append(net.IP(nil), ip...),
		bits: bits,
	}, nil
}

func (p *addressPool) allocate(deviceID string) string {
	for candidate := append(net.IP(nil), p.next...); p.network.Contains(candidate); candidate = incrementIP(candidate) {
		text := candidate.String()
		if !p.network.Contains(candidate) {
			break
		}
		if isNetworkOrBroadcast(candidate, p.network) {
			continue
		}
		if _, ok := p.used[text]; ok {
			continue
		}
		p.used[text] = deviceID
		p.next = incrementIP(candidate)
		return text
	}
	return ""
}

func (p *addressPool) claim(address, deviceID string) bool {
	ip := net.ParseIP(address)
	if ip == nil || !p.network.Contains(ip) || isNetworkOrBroadcast(ip, p.network) {
		return false
	}
	if owner, ok := p.used[ip.String()]; ok && owner != deviceID {
		return false
	}
	p.used[ip.String()] = deviceID
	return true
}

func (p *addressPool) release(address string) {
	delete(p.used, address)
}

func incrementIP(ip net.IP) net.IP {
	next := append(net.IP(nil), ip...)
	for i := len(next) - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			return next
		}
	}
	return next
}

func isNetworkOrBroadcast(ip net.IP, network *net.IPNet) bool {
	if ip.Equal(network.IP) {
		return true
	}
	ones, bits := network.Mask.Size()
	if bits == 32 && ones < 31 {
		last := append(net.IP(nil), network.IP.To4()...)
		hostBits := uint(bits - ones)
		for i := uint(0); i < hostBits; i++ {
			last = incrementIP(last)
		}
		return ip.Equal(last)
	}
	return false
}

func NewPrivateKey() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key), nil
}
