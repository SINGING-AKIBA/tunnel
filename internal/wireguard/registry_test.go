package wireguard

import (
	"encoding/base64"
	"path/filepath"
	"testing"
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
