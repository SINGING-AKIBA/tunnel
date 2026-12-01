package wireguard

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestEnrollmentCodeBindsTLSFingerprint(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	fingerprint := strings.Repeat("ab", 32)
	code, err := FormatEnrollmentCode(fingerprint, token)
	if err != nil {
		t.Fatal(err)
	}
	gotToken, gotFingerprint, err := ParseEnrollmentCode(code)
	if err != nil {
		t.Fatal(err)
	}
	if gotToken != token || gotFingerprint != fingerprint {
		t.Fatalf("parsed invitation = (%q, %q), want (%q, %q)", gotToken, gotFingerprint, token, fingerprint)
	}
}

func TestParseEnrollmentCodeKeepsLegacyRawToken(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	gotToken, fingerprint, err := ParseEnrollmentCode(token)
	if err != nil {
		t.Fatal(err)
	}
	if gotToken != token || fingerprint != "" {
		t.Fatalf("legacy code parsed as (%q, %q)", gotToken, fingerprint)
	}
}

func TestEnrollmentCodeRejectsInvalidFingerprintAndToken(t *testing.T) {
	if _, err := FormatEnrollmentCode("not-a-fingerprint", "token"); err == nil {
		t.Fatal("expected invalid fingerprint to be rejected")
	}
	if _, _, err := ParseEnrollmentCode("wg1.invalid.token"); err == nil {
		t.Fatal("expected malformed versioned code to be rejected")
	}
}
