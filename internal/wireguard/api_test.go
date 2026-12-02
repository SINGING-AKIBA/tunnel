package wireguard

import (
	"bytes"
	"errors"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnrollmentAPIEmbedsPinnedControlTLSFingerprint(t *testing.T) {
	registry, err := NewRegistry("", "10.249.0.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("cd", 32)
	handler := NewAPIWithSyncAndFingerprint(
		registry,
		func(*http.Request) bool { return true },
		nil,
		func() string { return fingerprint },
	)
	body := bytes.NewBufferString(`{"userId":"alice","deviceId":"alice-laptop","ttlSeconds":600}`)
	request := httptest.NewRequest(http.MethodPost, "/api/wireguard/enrollments", body)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create enrollment status = %d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	token, gotFingerprint, err := ParseEnrollmentCode(result.Code)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || gotFingerprint != fingerprint {
		t.Fatalf("invitation code did not carry TLS identity: code=%q fingerprint=%q", result.Code, gotFingerprint)
	}
}

func TestEnrollmentAPIRevokesInvitationWhenTLSIdentityUnavailable(t *testing.T) {
	registry, err := NewRegistry("", "10.249.1.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPIWithSyncAndFingerprint(
		registry,
		func(*http.Request) bool { return true },
		nil,
		func() string { return "" },
	)
	body := bytes.NewBufferString(`{"userId":"alice","deviceId":"alice-laptop","ttlSeconds":600}`)
	request := httptest.NewRequest(http.MethodPost, "/api/wireguard/enrollments", body)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing TLS identity status = %d body=%s", response.Code, response.Body.String())
	}
	got := registry.ListEnrollments()
	if len(got) != 1 || got[0].RevokedAt == nil {
		t.Fatalf("failed TLS invitation must remain auditable and revoked, got %+v", got)
	}
}
func TestUserQuotaAPIExposesUsageAndRejectsInvalidPeriod(t *testing.T) {
	registry, err := NewRegistry("", "10.249.2.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	publicKey := testPublicKeyFor("quota-api")
	if _, err := registry.CreateDevice("alice", "laptop", publicKey); err != nil {
		t.Fatal(err)
	}
	if err := registry.SetQuota("alice", UserQuota{
		MaxReceiveBytes: 500, MaxTransmitBytes: 800, Period: QuotaPeriodMonthly,
	}); err != nil {
		t.Fatal(err)
	}
	if err := registry.RecordPeerStats(publicKey, time.Now(), 123, 45); err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(registry, func(*http.Request) bool { return true })

	request := httptest.NewRequest(http.MethodGet, "/api/wireguard/users/alice", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("get quota status = %d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		Quota UserQuota `json:"quota"`
		Usage UserUsage `json:"usage"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Quota.Period != QuotaPeriodMonthly || result.Usage.ReceiveBytes != 123 || result.Usage.TransmitBytes != 45 {
		t.Fatalf("unexpected quota response: %+v", result)
	}

	invalid := httptest.NewRequest(http.MethodPut, "/api/wireguard/users/alice", bytes.NewBufferString("{\"period\":\"yearly\"}"))
	invalidResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid quota period status = %d body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
}
func TestAuditAPIListsNewestEventsWithBoundedLimit(t *testing.T) {
	registry, err := NewRegistry("", "10.249.3.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.CreateDevice("alice", "laptop", testPublicKeyFor("audit")); err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(registry, func(*http.Request) bool { return true })
	request := httptest.NewRequest(http.MethodGet, "/api/wireguard/audit?limit=10", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("audit list status = %d body=%s", response.Code, response.Body.String())
	}
	var events []AuditEvent
	if err := json.Unmarshal(response.Body.Bytes(), &events); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || events[0].Action != "create" || events[0].UserID != "alice" {
		t.Fatalf("unexpected audit history: %+v", events)
	}

	invalid := httptest.NewRequest(http.MethodGet, "/api/wireguard/audit?limit=zero", nil)
	invalidResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid audit limit status = %d", invalidResponse.Code)
	}
}

func TestEnrollmentAPIDoesNotCreateInvitationWhenDataPlaneNotReady(t *testing.T) {
	registry, err := NewRegistry("", "10.249.4.0/29", "")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPIWithReadiness(
		registry,
		func(*http.Request) bool { return true },
		nil,
		func() string { return strings.Repeat("ab", 32) },
		func() error { return errors.New("WireGuard 服务端数据面未启用") },
	)
	request := httptest.NewRequest(http.MethodPost, "/api/wireguard/enrollments",
		bytes.NewBufferString(`{"userId":"alice","deviceId":"alice-laptop","ttlSeconds":600}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("not-ready enrollment status = %d body=%s", response.Code, response.Body.String())
	}
	if got := registry.ListEnrollments(); len(got) != 0 {
		t.Fatalf("server must not issue invitations before data plane is ready: %+v", got)
	}
}
