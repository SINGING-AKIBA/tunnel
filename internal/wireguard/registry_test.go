package wireguard

import (
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"
)

func testPublicKey() string {
	return base64.StdEncoding.EncodeToString(make([]byte, 32))
}

func TestRegistryAllocatesAndPersistsDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	registry, err := NewRegistry(path, "10.240.0.0/30", "fd00:240::/126")
	if err != nil {
		t.Fatal(err)
	}
	device, err := registry.CreateDevice("user-1", "device-1", testPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if device.Address4 == "" || device.Address6 == "" {
		t.Fatalf("expected dual stack address: %+v", device)
	}
	if len(device.AllowedIPs) != 2 || !registry.Snapshot().Devices["device-1"].Enabled {
		t.Fatalf("unexpected device state: %+v", device)
	}
	reloaded, err := NewRegistry(path, "10.240.0.0/30", "fd00:240::/126")
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := reloaded.Get("device-1")
	if err != nil || loaded.PublicKey != testPublicKey() {
		t.Fatalf("reload failed: %+v %v", loaded, err)
	}
}

func TestRegistryRejectsDuplicateAndRevokes(t *testing.T) {
	registry, err := NewRegistry("", "10.241.0.0/30", "")
	if err != nil {
		t.Fatal(err)
	}
	key := testPublicKey()
	if _, err := registry.CreateDevice("u", "a", key); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.CreateDevice("u", "b", key); err != ErrDuplicate {
		t.Fatalf("expected duplicate key error, got %v", err)
	}
	if err := registry.Revoke("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.SetEnabled("a", true); err != ErrRevoked {
		t.Fatalf("expected revoked error, got %v", err)
	}
}

func TestRegistryEnrollmentIsOneTimeAndPersistent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	registry, err := NewRegistry(path, "10.246.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	view, code, err := registry.CreateEnrollment("alice", "alice-laptop", time.Minute)
	if err != nil || code == "" || view.DeviceID != "alice-laptop" {
		t.Fatalf("create enrollment = %#v %q %v", view, code, err)
	}
	// 普通客户端只提交邀请码和本机公钥，用户/设备身份从邀请码记录自动解析。
	device, err := registry.ConsumeEnrollment(code, "", "", testPublicKeyFor("enroll"))
	if err != nil {
		t.Fatal(err)
	}
	if device.UserID != "alice" || device.ID != "alice-laptop" || device.Address4 == "" {
		t.Fatalf("unexpected enrolled device: %#v", device)
	}
	if _, err := registry.ConsumeEnrollment(code, "alice", "alice-laptop", testPublicKeyFor("enroll-2")); err == nil {
		t.Fatal("enrollment token should be single-use")
	}

	reloaded, err := NewRegistry(path, "10.246.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := reloaded.Get("alice-laptop")
	if err != nil || loaded.PublicKey != device.PublicKey {
		t.Fatalf("enrolled device was not persisted: %#v %v", loaded, err)
	}
}

func TestRegistryPoolExhaustion(t *testing.T) {
	registry, err := NewRegistry("", "10.242.0.0/30", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if _, err := registry.CreateDevice("u", id, testPublicKeyFor(id)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := registry.CreateDevice("u", "c", testPublicKeyFor("c")); err != ErrAddressExhaust {
		t.Fatalf("expected pool exhaustion, got %v", err)
	}
}

func testPublicKeyFor(value string) string {
	raw := make([]byte, 32)
	copy(raw, value)
	return base64.StdEncoding.EncodeToString(raw)
}

func TestRegistryEnforcesUserQuota(t *testing.T) {
	registry, err := NewRegistry("", "10.243.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.SetQuota("u", UserQuota{MaxDevices: 1, MaxReceiveBytes: 100, MaxTransmitBytes: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.CreateDevice("u", "a", testPublicKeyFor("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.CreateDevice("u", "b", testPublicKeyFor("b")); err != ErrQuotaExceeded {
		t.Fatalf("expected device quota error, got %v", err)
	}
	if err := registry.RecordHandshake("a", time.Now(), 101, 1); err != ErrQuotaExceeded {
		t.Fatalf("expected receive quota error, got %v", err)
	}
	if err := registry.RecordHandshake("a", time.Now(), 100, 201); err != ErrQuotaExceeded {
		t.Fatalf("expected transmit quota error, got %v", err)
	}
	if err := registry.RecordHandshake("a", time.Now(), 100, 200); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryRecordsPeerStatsByPublicKey(t *testing.T) {
	registry, err := NewRegistry("", "10.244.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	key := testPublicKeyFor("peer")
	if _, err := registry.CreateDevice("u", "device", key); err != nil {
		t.Fatal(err)
	}
	when := time.Now().UTC()
	if err := registry.RecordPeerStats(key, when, 42, 24); err != nil {
		t.Fatal(err)
	}
	device, err := registry.Get("device")
	if err != nil {
		t.Fatal(err)
	}
	if device.ReceiveBytes != 42 || device.TransmitBytes != 24 || !device.LastHandshake.Equal(when) {
		t.Fatalf("unexpected stats: %+v", device)
	}
}

func TestRegistryRotatesPublicKey(t *testing.T) {
	registry, err := NewRegistry("", "10.245.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.CreateDevice("u", "a", testPublicKeyFor("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.CreateDevice("u", "b", testPublicKeyFor("b")); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RotateKey("a", testPublicKeyFor("b")); err != ErrDuplicate {
		t.Fatalf("expected duplicate key error, got %v", err)
	}
	rotated, err := registry.RotateKey("a", testPublicKeyFor("c"))
	if err != nil {
		t.Fatal(err)
	}
	if rotated.PublicKey != testPublicKeyFor("c") {
		t.Fatalf("unexpected rotated key %q", rotated.PublicKey)
	}
}

func TestRegistryEnrollmentRejectsMismatchedOptionalIdentity(t *testing.T) {
	registry, err := NewRegistry("", "10.247.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	_, code, err := registry.CreateEnrollment("alice", "alice-laptop", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ConsumeEnrollment(code, "bob", "", testPublicKeyFor("wrong-user")); err == nil {
		t.Fatal("expected mismatched optional user id to be rejected")
	}
}
