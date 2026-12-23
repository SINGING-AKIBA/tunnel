package wireguard

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	for i, id := range []string{"a", "b"} {
		device, err := registry.CreateDevice("u", id, testPublicKeyFor(id))
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("10.242.0.%d", i+1); device.Address4 != want {
			t.Fatalf("allocated %s, want %s", device.Address4, want)
		}
	}
	if _, err := registry.CreateDevice("u", "c", testPublicKeyFor("c")); err != ErrAddressExhaust {
		t.Fatalf("expected pool exhaustion, got %v", err)
	}
	if err := registry.Revoke("a"); err != nil {
		t.Fatal(err)
	}
	device, err := registry.CreateDevice("u", "c", testPublicKeyFor("c"))
	if err != nil || device.Address4 != "10.242.0.1" {
		t.Fatalf("released address was not reused: %s, %v", device.Address4, err)
	}
}

func TestAddressPoolSkipsActualBroadcast(t *testing.T) {
	p, err := newAddressPool("10.240.1.0/24", 4)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 254; i++ {
		want := fmt.Sprintf("10.240.1.%d", i)
		if got := p.allocate(want); got != want {
			t.Fatalf("allocated %s, want %s", got, want)
		}
	}
	if got := p.allocate("overflow"); got != "" {
		t.Fatalf("assigned a reserved address: %s", got)
	}
}

func TestPointToPointPoolKeepsBothAddressesAndStopsAtEnd(t *testing.T) {
	p, err := newAddressPool("192.0.2.0/31", 4)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.0.2.0", "192.0.2.1", ""} {
		if got := p.allocate("device"); got != want {
			t.Fatalf("allocated %q, want %q", got, want)
		}
	}
	p.release("192.0.2.1")
	if got := p.allocate("replacement"); got != "192.0.2.1" {
		t.Fatalf("last address was not released: %s", got)
	}
}

func TestRegistryReservesGatewaysAndProtectsExistingAssignments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	const v4, v6 = "10.250.0.0/24", "fd00:250::/120"
	const gateway4, gateway6 = "10.250.0.1/24", "fd00:250::1/120"
	r, err := NewRegistryWithGateways(path, v4, v6, gateway4, gateway6)
	if err != nil {
		t.Fatal(err)
	}
	d, err := r.CreateDevice("u", "first", testPublicKeyFor("first"))
	if err != nil || d.Address4 != "10.250.0.2" || d.Address6 != "fd00:250::2" {
		t.Fatalf("first assignment: %s %s, %v", d.Address4, d.Address6, err)
	}
	reloaded, err := NewRegistryWithGateways(path, v4, v6, gateway4, gateway6)
	if err != nil {
		t.Fatal(err)
	}
	d, err = reloaded.CreateDevice("u", "second", testPublicKeyFor("second"))
	if err != nil || d.Address4 != "10.250.0.3" || d.Address6 != "fd00:250::3" {
		t.Fatalf("after restart: %s %s, %v", d.Address4, d.Address6, err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRegistryWithGateways(path, v4, v6, "10.250.0.2/24", gateway6); err == nil ||
		!strings.Contains(err.Error(), "first") || !strings.Contains(err.Error(), "10.250.0.2") {
		t.Fatalf("missing gateway conflict details: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("conflict must leave persistent registry untouched: %v", err)
	}
}

func TestOverQuotaRejectsNewDevicesWithoutConsumingInvitation(t *testing.T) {
	r, err := NewRegistry("", "10.243.2.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetQuota("u", UserQuota{MaxTransmitBytes: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CreateDevice("u", "a", testPublicKeyFor("a")); err != nil {
		t.Fatal(err)
	}
	_, invitation, err := r.CreateEnrollment("u", "b", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RecordHandshake("a", time.Now(), 0, 11); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected traffic quota to apply, got %v", err)
	}
	if _, err := r.CreateDevice("u", "c", testPublicKeyFor("c")); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("direct creation: %v", err)
	}
	if _, err := r.ConsumeEnrollment(invitation, "", "", testPublicKeyFor("b")); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("automatic enrollment: %v", err)
	}
	if err := r.SetQuota("u", UserQuota{MaxTransmitBytes: 100}); err != nil {
		t.Fatal(err)
	}
	if d, err := r.ConsumeEnrollment(invitation, "", "", testPublicKeyFor("b")); err != nil || !d.Enabled {
		t.Fatalf("invitation after quota increase: enabled=%t, err=%v", d.Enabled, err)
	}
}

func testPublicKeyFor(value string) string {
	raw := make([]byte, 32)
	copy(raw, value)
	return base64.StdEncoding.EncodeToString(raw)
}

func TestRegistryEnforcesUserQuotaAcrossDevicesAndDisablesPeers(t *testing.T) {
	registry, err := NewRegistry("", "10.243.0.0/28", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.SetQuota("u", UserQuota{
		MaxDevices: 2, MaxReceiveBytes: 100, MaxTransmitBytes: 200, Period: QuotaPeriodLifetime,
	}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ id, key string }{{"a", "a"}, {"b", "b"}} {
		if _, err := registry.CreateDevice("u", item.id, testPublicKeyFor(item.key)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := registry.CreateDevice("u", "c", testPublicKeyFor("c")); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected device quota error, got %v", err)
	}

	if err := registry.RecordPeerStats(testPublicKeyFor("a"), time.Now(), 60, 80); err != nil {
		t.Fatal(err)
	}
	if err := registry.RecordPeerStats(testPublicKeyFor("b"), time.Now(), 41, 20); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected aggregate receive quota error, got %v", err)
	}
	for _, id := range []string{"a", "b"} {
		device, err := registry.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if device.Enabled {
			t.Fatalf("device %q must be disabled after user quota is exceeded", id)
		}
	}
	usage, ok := registry.GetUsage("u")
	if !ok || usage.ReceiveBytes != 101 || usage.TransmitBytes != 100 {
		t.Fatalf("unexpected aggregate user usage: %+v, found=%v", usage, ok)
	}
	if err := registry.RecordPeerStats(testPublicKeyFor("a"), time.Now(), 70, 90); !errors.Is(err, ErrDeviceDisabled) {
		t.Fatalf("disabled peer stats must not be accepted, got %v", err)
	}
}

func TestQuotaPeriodStartBoundaries(t *testing.T) {
	instant := time.Date(2026, time.December, 2, 15, 4, 5, 0, time.FixedZone("PST", -8*60*60))
	if got, want := quotaPeriodStart(instant, QuotaPeriodDaily), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("daily period start = %s, want %s", got, want)
	}
	if got, want := quotaPeriodStart(instant, QuotaPeriodWeekly), time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("weekly period start = %s, want %s", got, want)
	}
	if got, want := quotaPeriodStart(instant, QuotaPeriodMonthly), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("monthly period start = %s, want %s", got, want)
	}
	if got := quotaPeriodStart(instant, QuotaPeriodLifetime); !got.IsZero() {
		t.Fatalf("lifetime period start = %s, want zero", got)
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

func TestRegistryIssuesScopedDeviceCredentialAndPersistsOnlyHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	registry, err := NewRegistry(path, "10.248.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	_, invitation, err := registry.CreateEnrollment("alice", "alice-laptop", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := testPublicKeyFor("device-credential")
	device, credential, err := registry.ConsumeEnrollmentWithDeviceToken(invitation, "", "", publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if credential == "" || device.DeviceTokenHash != "" {
		t.Fatalf("credential must be returned once and hash must not escape: device=%+v credential=%q", device, credential)
	}
	if _, err := registry.AuthenticateDeviceToken(credential, publicKey); err != nil {
		t.Fatalf("new device credential should authenticate: %v", err)
	}
	if _, err := registry.AuthenticateDeviceToken(credential, testPublicKeyFor("wrong-key")); !errors.Is(err, ErrInvalidDeviceToken) {
		t.Fatalf("wrong public key should be rejected, got %v", err)
	}
	if _, _, err := registry.ConsumeEnrollmentWithDeviceToken(invitation, "", "", testPublicKeyFor("replay")); err == nil {
		t.Fatal("consumed invitation must not be reusable")
	}

	for _, view := range []Device{device, mustGetDevice(t, registry, "alice-laptop"), registry.List()[0], registry.Snapshot().Devices["alice-laptop"]} {
		if view.DeviceTokenHash != "" {
			t.Fatalf("device credential hash leaked through a public registry view: %+v", view)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), credential) {
		t.Fatal("registry state must never persist the plaintext device credential")
	}
	if !strings.Contains(string(data), hashEnrollmentToken(credential)) {
		t.Fatal("registry state must persist the device credential hash")
	}

	reloaded, err := NewRegistry(path, "10.248.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.AuthenticateDeviceToken(credential, publicKey); err != nil {
		t.Fatalf("device credential must survive server restart: %v", err)
	}
	if _, err := reloaded.SetEnabled("alice-laptop", false); err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.AuthenticateDeviceToken(credential, publicKey); !errors.Is(err, ErrDeviceDisabled) {
		t.Fatalf("disabled device must reject credentials, got %v", err)
	}
	if _, err := reloaded.SetEnabled("alice-laptop", true); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Revoke("alice-laptop"); err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.AuthenticateDeviceToken(credential, publicKey); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked device must reject credentials, got %v", err)
	}
}

func mustGetDevice(t *testing.T, registry *Registry, id string) Device {
	t.Helper()
	device, err := registry.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return device
}
func TestQuotaPeriodResetReenablesOnlyQuotaDisabledDevices(t *testing.T) {
	registry, err := NewRegistry("", "10.243.1.0/28", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.SetQuota("u", UserQuota{MaxReceiveBytes: 10, Period: QuotaPeriodDaily}); err != nil {
		t.Fatal(err)
	}
	publicKey := testPublicKeyFor("period-reset")
	if _, err := registry.CreateDevice("u", "quota-device", publicKey); err != nil {
		t.Fatal(err)
	}
	if err := registry.RecordPeerStats(publicKey, time.Now(), 11, 0); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected quota exceeded, got %v", err)
	}
	device, err := registry.Get("quota-device")
	if err != nil {
		t.Fatal(err)
	}
	if device.Enabled || device.QuotaDisabledAt == nil {
		t.Fatalf("quota exceeded device must carry quota disable marker: %+v", device)
	}
	if _, err := registry.SetEnabled("quota-device", true); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("manual re-enable must respect active quota, got %v", err)
	}

	nextPeriod := quotaPeriodStart(time.Now(), QuotaPeriodDaily).Add(24 * time.Hour)
	changed, err := registry.ResetExpiredQuotas(nextPeriod)
	if err != nil || !changed {
		t.Fatalf("reset expired quota = changed:%v err:%v", changed, err)
	}
	device, err = registry.Get("quota-device")
	if err != nil {
		t.Fatal(err)
	}
	if !device.Enabled || device.QuotaDisabledAt != nil {
		t.Fatalf("quota-disabled device should be re-enabled after reset: %+v", device)
	}
	usage, ok := registry.GetUsage("u")
	if !ok || usage.ReceiveBytes != 0 || !usage.PeriodStart.Equal(nextPeriod) {
		t.Fatalf("quota usage was not reset: %+v found=%v", usage, ok)
	}

	if _, err := registry.SetEnabled("quota-device", false); err != nil {
		t.Fatal(err)
	}
	changed, err = registry.ResetExpiredQuotas(nextPeriod.Add(24 * time.Hour))
	if err != nil || !changed {
		t.Fatalf("second quota reset = changed:%v err:%v", changed, err)
	}
	device, err = registry.Get("quota-device")
	if err != nil {
		t.Fatal(err)
	}
	if device.Enabled {
		t.Fatal("a manually disabled device must not be re-enabled by quota reset")
	}
}
