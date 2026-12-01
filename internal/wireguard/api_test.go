package wireguard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
