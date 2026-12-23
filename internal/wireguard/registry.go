// Package wireguard 提供 Tunnel WireGuard 控制面的状态模型和地址分配器。
package wireguard

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound               = errors.New("wireguard device not found")
	ErrDuplicate              = errors.New("wireguard device already exists")
	ErrAddressExhaust         = errors.New("wireguard address pool exhausted")
	ErrInvalidKey             = errors.New("invalid wireguard public key")
	ErrInvalidDeviceName      = errors.New("invalid wireguard device name")
	ErrInvalidAllowed         = errors.New("invalid allowed ips")
	ErrRevoked                = errors.New("wireguard device is revoked")
	ErrDeviceDisabled         = errors.New("wireguard device is disabled")
	ErrApprovalPending        = errors.New("wireguard device is awaiting administrator approval")
	ErrApprovalNotPending     = errors.New("wireguard device is not pending approval")
	ErrInvalidDeviceToken     = errors.New("invalid wireguard device credential")
	ErrInvalidEnrollmentToken = errors.New("invalid wireguard enrollment token")
	ErrQuotaExceeded          = errors.New("wireguard user quota exceeded")
	ErrInvalidQuota           = errors.New("invalid wireguard quota")
)

type Device struct {
	ID              string
	Name            string `json:"name,omitempty"`
	ApprovalStatus  string `json:"approvalStatus,omitempty"`
	UserID          string
	PublicKey       string
	Address4        string
	Address6        string
	AllowedIPs      []string
	Enabled         bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
	RevokedAt       *time.Time
	QuotaDisabledAt *time.Time `json:"quotaDisabledAt,omitempty"`
	LastHandshake   time.Time
	ReceiveBytes    uint64
	TransmitBytes   uint64
	// DeviceTokenHash is persisted for device-level reauthentication; cloneDevice
	// removes it from every management/API snapshot.
	DeviceTokenHash string `json:"deviceTokenHash,omitempty"`
}

type QuotaPeriod string

const (
	QuotaPeriodLifetime QuotaPeriod = "lifetime"
	QuotaPeriodDaily    QuotaPeriod = "daily"
	QuotaPeriodWeekly   QuotaPeriod = "weekly"
	QuotaPeriodMonthly  QuotaPeriod = "monthly"
)

type UserQuota struct {
	MaxDevices       int         `json:"maxDevices,omitempty"`
	MaxReceiveBytes  uint64      `json:"maxReceiveBytes,omitempty"`
	MaxTransmitBytes uint64      `json:"maxTransmitBytes,omitempty"`
	Period           QuotaPeriod `json:"period,omitempty"`
}

type UserUsage struct {
	PeriodStart   time.Time `json:"periodStart,omitempty"`
	ReceiveBytes  uint64    `json:"receiveBytes"`
	TransmitBytes uint64    `json:"transmitBytes"`
}

type State struct {
	Devices     map[string]Device
	UserQuotas  map[string]UserQuota
	UserUsage   map[string]UserUsage
	Enrollments []Enrollment
	Audit       []AuditEvent
	UpdatedAt   time.Time
}

// Enrollment 是一次性 WireGuard 设备注册邀请。TokenHash 只用于持久化，
// 不通过管理 API 返回；明文邀请码仅在创建时返回一次。
type Enrollment struct {
	ID         string     `json:"id"`
	UserID     string     `json:"userId"`
	DeviceID   string     `json:"deviceId"`
	DeviceName string     `json:"deviceName,omitempty"`
	TokenHash  string     `json:"tokenHash"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	UsedAt     *time.Time `json:"usedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

// EnrollmentView 是面板可见的邀请摘要，不包含邀请码哈希。
type EnrollmentView struct {
	ID         string     `json:"id"`
	UserID     string     `json:"userId"`
	DeviceID   string     `json:"deviceId"`
	DeviceName string     `json:"deviceName,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	UsedAt     *time.Time `json:"usedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

type AuditEvent struct {
	Time     time.Time `json:"time"`
	Action   string    `json:"action"`
	DeviceID string    `json:"deviceId,omitempty"`
	UserID   string    `json:"userId,omitempty"`
	Success  bool      `json:"success"`
	Reason   string    `json:"reason,omitempty"`
}

type Registry struct {
	mu    sync.RWMutex
	path  string
	state State
	v4    *addressPool
	v6    *addressPool
}

func NewRegistry(path, network4, network6 string) (*Registry, error) {
	return NewRegistryWithGateways(path, network4, network6, "", "")
}

// NewRegistryWithGateways 在加载已有设备前保留服务器的隧道地址。
func NewRegistryWithGateways(path, network4, network6, gateway4, gateway6 string) (*Registry, error) {
	r := &Registry{
		path:  path,
		state: State{Devices: map[string]Device{}, UserQuotas: map[string]UserQuota{}, UserUsage: map[string]UserUsage{}},
	}
	var err error
	if network4 != "" {
		r.v4, err = newAddressPool(network4, 4)
		if err != nil {
			return nil, fmt.Errorf("parse IPv4 pool: %w", err)
		}
		if err := r.v4.reserveGateway(gateway4); err != nil {
			return nil, fmt.Errorf("parse IPv4 gateway: %w", err)
		}
	}
	if network6 != "" {
		r.v6, err = newAddressPool(network6, 16)
		if err != nil {
			return nil, fmt.Errorf("parse IPv6 pool: %w", err)
		}
		if err := r.v6.reserveGateway(gateway6); err != nil {
			return nil, fmt.Errorf("parse IPv6 gateway: %w", err)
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
	return r.createDeviceLocked(userID, deviceID, publicKey)
}

func (r *Registry) createDeviceLocked(userID, deviceID, publicKey string) (Device, error) {
	device, err := r.createDeviceLockedUnpersisted(userID, deviceID, publicKey)
	if err != nil {
		_ = r.saveLocked()
		return Device{}, err
	}
	if err := r.saveLocked(); err != nil {
		delete(r.state.Devices, deviceID)
		r.releaseLocked(device)
		return Device{}, err
	}
	return cloneDevice(device), nil
}

// createDeviceLockedUnpersisted mutates the in-memory registry but leaves the
// durable commit to its caller. Enrollment uses it to persist device creation,
// invitation consumption and the device credential hash in one atomic write.
func (r *Registry) createDeviceLockedUnpersisted(userID, deviceID, publicKey string) (Device, error) {
	if _, ok := r.state.Devices[deviceID]; ok {
		r.auditLocked("create", deviceID, userID, false, "duplicate device id")
		return Device{}, ErrDuplicate
	}
	quota, hasQuota := r.state.UserQuotas[userID]
	if hasQuota {
		period, err := normalizeQuotaPeriod(quota.Period)
		if err != nil {
			return Device{}, err
		}
		usage := r.state.UserUsage[userID]
		if usage.PeriodStart.Equal(quotaPeriodStart(time.Now(), period)) && userQuotaExceeded(usage, quota) {
			r.auditLocked("create", deviceID, userID, false, ErrQuotaExceeded.Error())
			return Device{}, ErrQuotaExceeded
		}
	}
	if quota.MaxDevices > 0 {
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
	for _, existing := range r.state.Devices {
		if existing.PublicKey == publicKey {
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
		Enabled:    true, ApprovalStatus: "approved", CreatedAt: now, UpdatedAt: now,
	}
	r.state.Devices[deviceID] = device
	r.auditLocked("create", deviceID, userID, true, "")
	return device, nil
}

// CreateEnrollment 创建一次性设备注册邀请，并返回明文邀请码。
// 为兼容旧调用，显式传入的用户/设备 ID 会被保留。
func (r *Registry) CreateEnrollment(userID, deviceID string, ttl time.Duration) (EnrollmentView, string, error) {
	return r.CreateEnrollmentWithName(userID, deviceID, "", ttl)
}

// CreateEnrollmentWithName 在管理员未提供 ID 时安全生成身份标识，
// 并将设备显示名称、邀请和身份绑定在同一份持久化状态中。
func (r *Registry) CreateEnrollmentWithName(userID, deviceID, deviceName string, ttl time.Duration) (EnrollmentView, string, error) {
	userID = strings.TrimSpace(userID)
	deviceID = strings.TrimSpace(deviceID)
	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		deviceName = "新设备"
	}
	if len([]rune(deviceName)) > 64 {
		return EnrollmentView{}, "", fmt.Errorf("%w: 最多 64 个字符", ErrInvalidDeviceName)
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return EnrollmentView{}, "", fmt.Errorf("generate enrollment token: %w", err)
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	idRaw := make([]byte, 8)
	if _, err := rand.Read(idRaw); err != nil {
		return EnrollmentView{}, "", fmt.Errorf("generate enrollment id: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if userID == "" {
		for attempt := 0; attempt < 4; attempt++ {
			candidate, err := randomRegistryID("usr")
			if err != nil {
				return EnrollmentView{}, "", fmt.Errorf("generate user id: %w", err)
			}
			if !r.userIDExistsLocked(candidate) {
				userID = candidate
				break
			}
		}
		if userID == "" {
			return EnrollmentView{}, "", errors.New("failed to allocate a unique wireguard user id")
		}
	}
	if deviceID == "" {
		for attempt := 0; attempt < 4; attempt++ {
			candidate, err := randomRegistryID("dev")
			if err != nil {
				return EnrollmentView{}, "", fmt.Errorf("generate device id: %w", err)
			}
			if !r.deviceIDExistsLocked(candidate) {
				deviceID = candidate
				break
			}
		}
		if deviceID == "" {
			return EnrollmentView{}, "", errors.New("failed to allocate a unique wireguard device id")
		}
	}
	if r.deviceIDExistsLocked(deviceID) {
		return EnrollmentView{}, "", ErrDuplicate
	}
	now := time.Now().UTC()
	record := Enrollment{
		ID: idForEnrollment(idRaw), UserID: userID, DeviceID: deviceID, DeviceName: deviceName,
		TokenHash: hashEnrollmentToken(code), CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
	r.state.Enrollments = append(r.state.Enrollments, record)
	r.auditLocked("enrollment-create", record.DeviceID, record.UserID, true, "")
	if err := r.saveLocked(); err != nil {
		r.state.Enrollments = r.state.Enrollments[:len(r.state.Enrollments)-1]
		r.state.Audit = r.state.Audit[:previousAuditLen]
		r.state.UpdatedAt = previousUpdatedAt
		return EnrollmentView{}, "", err
	}
	return enrollmentView(record), code, nil
}

func randomRegistryID(prefix string) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(raw), nil
}

func (r *Registry) userIDExistsLocked(userID string) bool {
	if _, ok := r.state.UserQuotas[userID]; ok {
		return true
	}
	if _, ok := r.state.UserUsage[userID]; ok {
		return true
	}
	for _, device := range r.state.Devices {
		if device.UserID == userID {
			return true
		}
	}
	for _, enrollment := range r.state.Enrollments {
		if enrollment.UserID == userID {
			return true
		}
	}
	return false
}

func (r *Registry) deviceIDExistsLocked(deviceID string) bool {
	if _, ok := r.state.Devices[deviceID]; ok {
		return true
	}
	for _, enrollment := range r.state.Enrollments {
		if enrollment.DeviceID == deviceID {
			return true
		}
	}
	return false
}

func (r *Registry) ListEnrollments() []EnrollmentView {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]EnrollmentView, 0, len(r.state.Enrollments))
	for _, item := range r.state.Enrollments {
		result = append(result, enrollmentView(item))
	}
	return result
}

func (r *Registry) RevokeEnrollment(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.state.Enrollments {
		if r.state.Enrollments[i].ID != id {
			continue
		}
		if r.state.Enrollments[i].UsedAt != nil {
			return ErrDuplicate
		}
		if r.state.Enrollments[i].RevokedAt != nil {
			return nil
		}
		previous := r.state.Enrollments[i].RevokedAt
		previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
		now := time.Now().UTC()
		r.state.Enrollments[i].RevokedAt = &now
		r.auditLocked("enrollment-revoke", r.state.Enrollments[i].DeviceID, r.state.Enrollments[i].UserID, true, "")
		if err := r.saveLocked(); err != nil {
			r.state.Enrollments[i].RevokedAt = previous
			r.state.Audit = r.state.Audit[:previousAuditLen]
			r.state.UpdatedAt = previousUpdatedAt
			return err
		}
		return nil
	}
	return ErrNotFound
}

// CleanupExpiredEnrollments marks expired, unused invitations as revoked while
// retaining their audit/history rows and permanently reserving their device IDs.
func (r *Registry) CleanupExpiredEnrollments(now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	previous := append([]Enrollment(nil), r.state.Enrollments...)
	previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
	cleaned := 0
	for i := range r.state.Enrollments {
		item := &r.state.Enrollments[i]
		if item.UsedAt != nil || item.RevokedAt != nil || now.Before(item.ExpiresAt) {
			continue
		}
		expiredAt := now
		item.RevokedAt = &expiredAt
		r.auditLocked("enrollment-expire", item.DeviceID, item.UserID, true, "invitation expired and cleaned")
		cleaned++
	}
	if cleaned == 0 {
		return 0, nil
	}
	if err := r.saveLocked(); err != nil {
		r.state.Enrollments = previous
		r.state.Audit = r.state.Audit[:previousAuditLen]
		r.state.UpdatedAt = previousUpdatedAt
		return 0, err
	}
	return cleaned, nil
}

// ConsumeEnrollment 校验并一次性消费邀请码，同时创建 WireGuard 设备。
// Deprecated for client authentication; use ConsumeEnrollmentWithDeviceToken.
func (r *Registry) ConsumeEnrollment(code, userID, deviceID, publicKey string) (Device, error) {
	device, _, err := r.consumeEnrollment(code, userID, deviceID, publicKey, "", false)
	return device, err
}

// ConsumeEnrollmentWithDeviceToken atomically consumes an invitation, creates
// the device and persists only a hash of the newly issued device credential.
// The plaintext credential is returned exactly once to the registering client.
func (r *Registry) ConsumeEnrollmentWithDeviceToken(code, userID, deviceID, publicKey string) (Device, string, error) {
	return r.ConsumeEnrollmentWithDeviceTokenAndApproval(code, userID, deviceID, publicKey, false)
}

// ConsumeEnrollmentWithDeviceTokenAndApproval binds the server's approval policy
// to the device at the moment its one-time invitation is consumed.
func (r *Registry) ConsumeEnrollmentWithDeviceTokenAndApproval(code, userID, deviceID, publicKey string, requireApproval bool) (Device, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Device{}, "", fmt.Errorf("generate device credential: %w", err)
	}
	credential := base64.RawURLEncoding.EncodeToString(raw)
	device, _, err := r.consumeEnrollment(code, userID, deviceID, publicKey, hashEnrollmentToken(credential), requireApproval)
	if err != nil {
		return Device{}, "", err
	}
	return device, credential, nil
}

func (r *Registry) consumeEnrollment(code, userID, deviceID, publicKey, credentialHash string, requireApproval bool) (Device, bool, error) {
	if err := validatePublicKey(publicKey); err != nil {
		return Device{}, false, err
	}
	if strings.TrimSpace(code) == "" {
		return Device{}, false, ErrInvalidDeviceToken
	}
	hash := hashEnrollmentToken(code)
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.state.Enrollments {
		item := &r.state.Enrollments[i]
		if subtle.ConstantTimeCompare([]byte(item.TokenHash), []byte(hash)) != 1 {
			continue
		}
		reason := ""
		switch {
		case item.RevokedAt != nil:
			reason = "enrollment revoked"
		case item.UsedAt != nil:
			reason = "enrollment already used"
		case !time.Now().UTC().Before(item.ExpiresAt):
			reason = "enrollment expired"
		case strings.TrimSpace(userID) != "" && item.UserID != strings.TrimSpace(userID):
			reason = "enrollment user mismatch"
		case strings.TrimSpace(deviceID) != "" && item.DeviceID != strings.TrimSpace(deviceID):
			reason = "enrollment device mismatch"
		}
		if reason != "" {
			r.auditLocked("enrollment-consume", item.DeviceID, item.UserID, false, reason)
			_ = r.saveLocked()
			return Device{}, false, fmt.Errorf("%w: %s", ErrInvalidEnrollmentToken, reason)
		}

		device, err := r.createDeviceLockedUnpersisted(item.UserID, item.DeviceID, publicKey)
		if err != nil {
			_ = r.saveLocked()
			return Device{}, false, err
		}
		device.Name = item.DeviceName
		if requireApproval {
			device.Enabled = false
			device.ApprovalStatus = "pending"
		}
		device.DeviceTokenHash = credentialHash
		r.state.Devices[device.ID] = device
		now := time.Now().UTC()
		item.UsedAt = &now
		r.auditLocked("enrollment-consume", device.ID, device.UserID, true, "")
		if err := r.saveLocked(); err != nil {
			delete(r.state.Devices, device.ID)
			r.releaseLocked(device)
			item.UsedAt = nil
			return Device{}, false, err
		}
		return cloneDevice(device), true, nil
	}
	r.auditLocked("enrollment-consume", "", "", false, "invalid enrollment token")
	_ = r.saveLocked()
	return Device{}, false, ErrInvalidEnrollmentToken
}

// AuthenticateDeviceToken authenticates a previously enrolled device using
// its one-time-issued credential and the public key corresponding to its key.
func (r *Registry) AuthenticateDeviceToken(token, publicKey string) (Device, error) {
	if strings.TrimSpace(token) == "" || validatePublicKey(publicKey) != nil {
		return Device{}, ErrInvalidDeviceToken
	}
	hash := hashEnrollmentToken(token)
	r.mu.Lock()
	defer r.mu.Unlock()
	for deviceID, device := range r.state.Devices {
		if device.DeviceTokenHash == "" || subtle.ConstantTimeCompare([]byte(device.DeviceTokenHash), []byte(hash)) != 1 {
			continue
		}
		switch {
		case device.RevokedAt != nil || device.ApprovalStatus == "rejected":
			r.auditLocked("device-auth", deviceID, device.UserID, false, ErrRevoked.Error())
			_ = r.saveLocked()
			return Device{}, ErrRevoked
		case device.PublicKey != publicKey:
			r.auditLocked("device-auth", deviceID, device.UserID, false, "device public key mismatch")
			_ = r.saveLocked()
			return Device{}, ErrInvalidDeviceToken
		case device.ApprovalStatus == "pending":
			r.auditLocked("device-auth-pending", deviceID, device.UserID, true, ErrApprovalPending.Error())
			if err := r.saveLocked(); err != nil {
				return Device{}, err
			}
			return cloneDevice(device), nil
		case !device.Enabled:
			r.auditLocked("device-auth", deviceID, device.UserID, false, ErrDeviceDisabled.Error())
			_ = r.saveLocked()
			return Device{}, ErrDeviceDisabled
		}
		r.auditLocked("device-auth", deviceID, device.UserID, true, "")
		if err := r.saveLocked(); err != nil {
			return Device{}, err
		}
		return cloneDevice(device), nil
	}
	r.auditLocked("device-auth", "", "", false, "invalid device credential")
	_ = r.saveLocked()
	return Device{}, ErrInvalidDeviceToken
}

func enrollmentView(item Enrollment) EnrollmentView {
	return EnrollmentView{ID: item.ID, UserID: item.UserID, DeviceID: item.DeviceID, DeviceName: item.DeviceName, CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt, UsedAt: item.UsedAt, RevokedAt: item.RevokedAt}
}

func hashEnrollmentToken(value string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return hex.EncodeToString(sum[:])
}

func idForEnrollment(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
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
	if device.ApprovalStatus == "pending" {
		return Device{}, ErrApprovalPending
	}
	if device.ApprovalStatus == "rejected" {
		return Device{}, ErrRevoked
	}

	previous := device
	previousUsage, usageExisted := r.state.UserUsage[device.UserID]
	previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
	now := time.Now().UTC()
	if enabled {
		if quota, exists := r.state.UserQuotas[device.UserID]; exists {
			period, err := normalizeQuotaPeriod(quota.Period)
			if err != nil {
				return Device{}, err
			}
			usage := r.state.UserUsage[device.UserID]
			periodStart := quotaPeriodStart(now, period)
			if !usage.PeriodStart.Equal(periodStart) {
				usage = UserUsage{PeriodStart: periodStart}
			}
			if userQuotaExceeded(usage, quota) {
				return Device{}, ErrQuotaExceeded
			}
			r.state.UserUsage[device.UserID] = usage
		}
		device.Enabled = true
		device.QuotaDisabledAt = nil
	} else {
		device.Enabled = false
		device.QuotaDisabledAt = nil
	}
	device.UpdatedAt = now
	r.state.Devices[deviceID] = device
	action := "disable"
	if enabled {
		action = "enable"
	}
	r.auditLocked(action, deviceID, device.UserID, true, "")
	if err := r.saveLocked(); err != nil {
		r.state.Devices[deviceID] = previous
		if usageExisted {
			r.state.UserUsage[device.UserID] = previousUsage
		} else {
			delete(r.state.UserUsage, device.UserID)
		}
		r.state.Audit = r.state.Audit[:previousAuditLen]
		r.state.UpdatedAt = previousUpdatedAt
		return Device{}, err
	}
	return cloneDevice(device), nil
}

// SetApproval approves or rejects a newly enrolled device.
func (r *Registry) SetApproval(deviceID string, approved bool) (Device, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	device, ok := r.state.Devices[deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	if device.RevokedAt != nil || device.ApprovalStatus == "rejected" {
		return Device{}, ErrRevoked
	}
	if device.ApprovalStatus == "approved" {
		if approved {
			return cloneDevice(device), nil
		}
		return Device{}, ErrApprovalNotPending
	}
	if device.ApprovalStatus != "pending" {
		return Device{}, ErrApprovalNotPending
	}

	previous := device
	previousUsage, usageExisted := r.state.UserUsage[device.UserID]
	previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
	now := time.Now().UTC()
	if approved {
		if quota, exists := r.state.UserQuotas[device.UserID]; exists {
			period, err := normalizeQuotaPeriod(quota.Period)
			if err != nil {
				return Device{}, err
			}
			usage := r.state.UserUsage[device.UserID]
			periodStart := quotaPeriodStart(now, period)
			if !usage.PeriodStart.Equal(periodStart) {
				usage = UserUsage{PeriodStart: periodStart}
				r.state.UserUsage[device.UserID] = usage
			}
			if userQuotaExceeded(usage, quota) {
				return Device{}, ErrQuotaExceeded
			}
		}
		device.Enabled = true
		device.ApprovalStatus = "approved"
		r.auditLocked("device-approve", deviceID, device.UserID, true, "")
	} else {
		device.Enabled = false
		device.ApprovalStatus = "rejected"
		device.RevokedAt = &now
		r.auditLocked("device-reject", deviceID, device.UserID, true, "")
	}
	device.UpdatedAt = now
	r.state.Devices[deviceID] = device
	if err := r.saveLocked(); err != nil {
		r.state.Devices[deviceID] = previous
		if usageExisted {
			r.state.UserUsage[device.UserID] = previousUsage
		} else {
			delete(r.state.UserUsage, device.UserID)
		}
		r.state.Audit = r.state.Audit[:previousAuditLen]
		r.state.UpdatedAt = previousUpdatedAt
		return Device{}, err
	}
	if !approved {
		r.releaseLocked(device)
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
	previous := device
	previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
	now := time.Now().UTC()
	device.Enabled = false
	device.QuotaDisabledAt = nil
	device.RevokedAt = &now
	device.UpdatedAt = now
	r.state.Devices[deviceID] = device
	r.auditLocked("revoke", deviceID, device.UserID, true, "")
	if err := r.saveLocked(); err != nil {
		r.state.Devices[deviceID] = previous
		r.state.Audit = r.state.Audit[:previousAuditLen]
		r.state.UpdatedAt = previousUpdatedAt
		return err
	}
	r.releaseLocked(device)
	return nil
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
		return fmt.Errorf("%w: max devices cannot be negative", ErrInvalidQuota)
	}
	period, err := normalizeQuotaPeriod(quota.Period)
	if err != nil {
		return err
	}
	quota.Period = period

	r.mu.Lock()
	defer r.mu.Unlock()
	previousQuota, quotaExisted := r.state.UserQuotas[userID]
	previousUsage, usageExisted := r.state.UserUsage[userID]
	previousDevices := cloneDeviceMap(r.state.Devices)
	previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
	now := time.Now().UTC()
	r.state.UserQuotas[userID] = quota
	periodStart := quotaPeriodStart(now, quota.Period)
	if !usageExisted || !previousUsage.PeriodStart.Equal(periodStart) {
		r.state.UserUsage[userID] = UserUsage{PeriodStart: periodStart}
	}
	usage := r.state.UserUsage[userID]
	r.auditLocked("quota", "", userID, true, "")
	if userQuotaExceeded(usage, quota) {
		r.disableUserDevicesLocked(userID, now)
		r.auditLocked("quota-exceeded", "", userID, false, "configured traffic quota is already exceeded")
	} else {
		r.enableQuotaDisabledDevicesLocked(userID, now)
	}
	if err := r.saveLocked(); err != nil {
		if quotaExisted {
			r.state.UserQuotas[userID] = previousQuota
		} else {
			delete(r.state.UserQuotas, userID)
		}
		if usageExisted {
			r.state.UserUsage[userID] = previousUsage
		} else {
			delete(r.state.UserUsage, userID)
		}
		r.state.Devices = previousDevices
		r.state.Audit = r.state.Audit[:previousAuditLen]
		r.state.UpdatedAt = previousUpdatedAt
		return err
	}
	return nil
}

func (r *Registry) GetQuota(userID string) (UserQuota, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	quota, ok := r.state.UserQuotas[userID]
	if ok && quota.Period == "" {
		quota.Period = QuotaPeriodLifetime
	}
	return quota, ok
}

func (r *Registry) GetUsage(userID string) (UserUsage, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	usage, ok := r.state.UserUsage[userID]
	return usage, ok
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

func (r *Registry) ListAudit(limit int) []AuditEvent {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	start := len(r.state.Audit) - limit
	if start < 0 {
		start = 0
	}
	result := make([]AuditEvent, 0, len(r.state.Audit)-start)
	for i := len(r.state.Audit) - 1; i >= start; i-- {
		result = append(result, r.state.Audit[i])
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
	if !device.Enabled {
		return ErrDeviceDisabled
	}

	quota, hasQuota := r.state.UserQuotas[device.UserID]
	period := QuotaPeriodLifetime
	if hasQuota {
		var err error
		period, err = normalizeQuotaPeriod(quota.Period)
		if err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	previousDevices := cloneDeviceMap(r.state.Devices)
	previousUsage, usageExisted := r.state.UserUsage[device.UserID]
	previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
	previousReceive, previousTransmit := device.ReceiveBytes, device.TransmitBytes
	device.LastHandshake = at.UTC()
	device.ReceiveBytes = rx
	device.TransmitBytes = tx
	device.UpdatedAt = now
	r.state.Devices[deviceID] = device

	quotaExceeded := false
	if hasQuota {
		usage := r.state.UserUsage[device.UserID]
		periodStart := quotaPeriodStart(now, period)
		if !usage.PeriodStart.Equal(periodStart) {
			usage = UserUsage{PeriodStart: periodStart}
		}
		usage.ReceiveBytes = saturatingAdd(usage.ReceiveBytes, counterDelta(rx, previousReceive))
		usage.TransmitBytes = saturatingAdd(usage.TransmitBytes, counterDelta(tx, previousTransmit))
		r.state.UserUsage[device.UserID] = usage
		quotaExceeded = userQuotaExceeded(usage, quota)
		if quotaExceeded {
			r.disableUserDevicesLocked(device.UserID, now)
			r.auditLocked("quota-exceeded", "", device.UserID, false,
				fmt.Sprintf("receive=%d/%d transmit=%d/%d period=%s",
					usage.ReceiveBytes, quota.MaxReceiveBytes, usage.TransmitBytes, quota.MaxTransmitBytes, period))
		}
	}

	if err := r.saveLocked(); err != nil {
		r.state.Devices = previousDevices
		if usageExisted {
			r.state.UserUsage[device.UserID] = previousUsage
		} else {
			delete(r.state.UserUsage, device.UserID)
		}
		r.state.Audit = r.state.Audit[:previousAuditLen]
		r.state.UpdatedAt = previousUpdatedAt
		return err
	}
	if quotaExceeded {
		return ErrQuotaExceeded
	}
	return nil
}

func (r *Registry) Snapshot() State {
	r.mu.RLock()
	defer r.mu.RUnlock()
	snapshot := State{
		Devices:    make(map[string]Device, len(r.state.Devices)),
		UserQuotas: make(map[string]UserQuota, len(r.state.UserQuotas)),
		UserUsage:  make(map[string]UserUsage, len(r.state.UserUsage)),
		UpdatedAt:  r.state.UpdatedAt,
	}
	for id, device := range r.state.Devices {
		snapshot.Devices[id] = cloneDevice(device)
	}
	for userID, quota := range r.state.UserQuotas {
		snapshot.UserQuotas[userID] = quota
	}
	for userID, usage := range r.state.UserUsage {
		snapshot.UserUsage[userID] = usage
	}
	snapshot.Audit = append([]AuditEvent(nil), r.state.Audit...)
	return snapshot
}

func normalizeQuotaPeriod(period QuotaPeriod) (QuotaPeriod, error) {
	if period == "" {
		return QuotaPeriodLifetime, nil
	}
	switch period {
	case QuotaPeriodLifetime, QuotaPeriodDaily, QuotaPeriodWeekly, QuotaPeriodMonthly:
		return period, nil
	default:
		return "", fmt.Errorf("%w: unsupported quota period %q", ErrInvalidQuota, period)
	}
}

func quotaPeriodStart(now time.Time, period QuotaPeriod) time.Time {
	now = now.UTC()
	switch period {
	case QuotaPeriodDaily:
		return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	case QuotaPeriodWeekly:
		daysSinceMonday := (int(now.Weekday()) + 6) % 7
		start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		return start.AddDate(0, 0, -daysSinceMonday)
	case QuotaPeriodMonthly:
		return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	default:
		return time.Time{}
	}
}

func counterDelta(current, previous uint64) uint64 {
	if current < previous {
		// WireGuard counters may reset when the kernel interface is recreated.
		return current
	}
	return current - previous
}

func saturatingAdd(left, right uint64) uint64 {
	if ^uint64(0)-left < right {
		return ^uint64(0)
	}
	return left + right
}

func userQuotaExceeded(usage UserUsage, quota UserQuota) bool {
	return (quota.MaxReceiveBytes > 0 && usage.ReceiveBytes > quota.MaxReceiveBytes) ||
		(quota.MaxTransmitBytes > 0 && usage.TransmitBytes > quota.MaxTransmitBytes)
}

func cloneDeviceMap(devices map[string]Device) map[string]Device {
	result := make(map[string]Device, len(devices))
	for id, device := range devices {
		result[id] = device
	}
	return result
}

func (r *Registry) disableUserDevicesLocked(userID string, now time.Time) {
	for id, device := range r.state.Devices {
		if device.UserID != userID || device.RevokedAt != nil || !device.Enabled {
			continue
		}
		device.Enabled = false
		quotaDisabledAt := now
		device.QuotaDisabledAt = &quotaDisabledAt
		device.UpdatedAt = now
		r.state.Devices[id] = device
	}
}

func (r *Registry) enableQuotaDisabledDevicesLocked(userID string, now time.Time) {
	for id, device := range r.state.Devices {
		if device.UserID != userID || device.RevokedAt != nil || device.QuotaDisabledAt == nil {
			continue
		}
		device.Enabled = true
		device.QuotaDisabledAt = nil
		device.UpdatedAt = now
		r.state.Devices[id] = device
		r.auditLocked("quota-reset-enable", id, userID, true, "")
	}
}

// ResetExpiredQuotas resets daily, weekly and monthly usage windows and
// re-enables only devices that were disabled by the quota mechanism. Manual
// administrator disables and revoked devices are never re-enabled.
func (r *Registry) ResetExpiredQuotas(now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now = now.UTC()
	previousDevices := cloneDeviceMap(r.state.Devices)
	previousUsage := make(map[string]UserUsage, len(r.state.UserUsage))
	for userID, usage := range r.state.UserUsage {
		previousUsage[userID] = usage
	}
	previousAuditLen, previousUpdatedAt := len(r.state.Audit), r.state.UpdatedAt
	changed := false
	for userID, quota := range r.state.UserQuotas {
		period, err := normalizeQuotaPeriod(quota.Period)
		if err != nil {
			return false, err
		}
		periodStart := quotaPeriodStart(now, period)
		usage := r.state.UserUsage[userID]
		if usage.PeriodStart.Equal(periodStart) {
			continue
		}
		r.state.UserUsage[userID] = UserUsage{PeriodStart: periodStart}
		r.enableQuotaDisabledDevicesLocked(userID, now)
		changed = true
	}
	if !changed {
		return false, nil
	}
	if err := r.saveLocked(); err != nil {
		r.state.Devices = previousDevices
		r.state.UserUsage = previousUsage
		r.state.Audit = r.state.Audit[:previousAuditLen]
		r.state.UpdatedAt = previousUpdatedAt
		return false, err
	}
	return true, nil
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
	if state.UserUsage == nil {
		state.UserUsage = map[string]UserUsage{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state = state
	for id, device := range state.Devices {
		// States written before approval support represent already-active devices.
		if device.ApprovalStatus == "" {
			device.ApprovalStatus = "approved"
			r.state.Devices[id] = device
		}
		if device.RevokedAt == nil {
			if r.v4 != nil && device.Address4 != "" && !r.v4.claim(device.Address4, id) {
				return fmt.Errorf("设备 %q 的 IPv4 地址 %q 重复、越界或与网关/保留地址冲突，请备份设备状态并核对地址池、网关和设备地址", id, device.Address4)
			}
			if r.v6 != nil && device.Address6 != "" && !r.v6.claim(device.Address6, id) {
				return fmt.Errorf("设备 %q 的 IPv6 地址 %q 重复、越界或与网关/保留地址冲突，请备份设备状态并核对地址池、网关和设备地址", id, device.Address6)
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
	return writeRegistryState(r.path, data)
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
	device.DeviceTokenHash = ""
	return device
}

type addressPool struct {
	network *net.IPNet
	used    map[string]string
	next    net.IP
	gateway net.IP
}

func newAddressPool(cidr string, bits int) (*addressPool, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	if (bits == 4 && ip.To4() == nil) || (bits == 16 && ip.To4() != nil) {
		return nil, errors.New("address family mismatch")
	}
	return &addressPool{
		network: network, used: map[string]string{},
		next: network.IP,
	}, nil
}

func (p *addressPool) reserveGateway(cidr string) error {
	if strings.TrimSpace(cidr) == "" {
		return nil
	}
	ip, _, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return err
	}
	if (ip.To4() == nil) != (p.network.IP.To4() == nil) {
		return errors.New("address family mismatch")
	}
	p.gateway = ip
	return nil
}

func (p *addressPool) allocate(deviceID string) string {
	for p.next != nil && p.network.Contains(p.next) {
		candidate := p.next
		p.next = incrementIP(candidate)
		if candidate.Equal(p.gateway) || isNetworkOrBroadcast(candidate, p.network) {
			continue
		}
		text := candidate.String()
		if _, ok := p.used[text]; ok {
			continue
		}
		p.used[text] = deviceID
		return text
	}
	return ""
}

func (p *addressPool) claim(address, deviceID string) bool {
	ip := net.ParseIP(address)
	if ip == nil || !p.network.Contains(ip) || ip.Equal(p.gateway) || isNetworkOrBroadcast(ip, p.network) {
		return false
	}
	if owner, ok := p.used[ip.String()]; ok && owner != deviceID {
		return false
	}
	p.used[ip.String()] = deviceID
	return true
}

func (p *addressPool) release(address string) {
	ip := net.ParseIP(address)
	if ip == nil {
		return
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if _, exists := p.used[ip.String()]; !exists {
		return
	}
	delete(p.used, ip.String())
	// 仅向前回收，不能跳过游标之前其他尚未使用的地址。
	if p.next == nil || bytes.Compare(ip, p.next) < 0 {
		p.next = ip
	}
}

func incrementIP(ip net.IP) net.IP {
	next := append(net.IP(nil), ip...)
	for i := len(next) - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			return next
		}
	}
	return nil
}

func isNetworkOrBroadcast(ip net.IP, network *net.IPNet) bool {
	ones, bits := network.Mask.Size()
	if ones >= bits-1 {
		return false // 点对点和单主机前缀没有保留的网络地址或广播地址。
	}
	if ip.Equal(network.IP) {
		return true
	}
	if bits != 32 {
		return false
	}
	base := network.IP.To4()
	for i, octet := range ip.To4() {
		if octet != base[i]|^network.Mask[i] {
			return false
		}
	}
	return true
}

func NewPrivateKey() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key), nil
}
