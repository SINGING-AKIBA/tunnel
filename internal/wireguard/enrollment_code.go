package wireguard

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

const enrollmentCodeVersion = "wg1"

// FormatEnrollmentCode binds a one-time invitation to the server certificate
// fingerprint. The client uses the fingerprint to pin TLS before sending the
// bearer invitation or its long-lived device credential.
func FormatEnrollmentCode(fingerprint, token string) (string, error) {
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	decodedFingerprint, err := hex.DecodeString(fingerprint)
	if err != nil || len(decodedFingerprint) != 32 {
		return "", errors.New("invalid control TLS certificate fingerprint")
	}
	decodedToken, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil || len(decodedToken) != 32 {
		return "", errors.New("invalid WireGuard enrollment token")
	}
	return enrollmentCodeVersion + "." + fingerprint + "." + strings.TrimSpace(token), nil
}

// ParseEnrollmentCode returns the registry token and pinned server fingerprint.
// Raw legacy tokens are returned with an empty fingerprint so existing
// administrator-authenticated clients can be migrated without data loss.
func ParseEnrollmentCode(code string) (token, fingerprint string, err error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return "", "", errors.New("WireGuard enrollment code is empty")
	}
	parts := strings.Split(code, ".")
	if len(parts) == 1 {
		return code, "", nil
	}
	if len(parts) != 3 || parts[0] != enrollmentCodeVersion {
		return "", "", errors.New("unsupported WireGuard enrollment code format")
	}
	normalized, err := FormatEnrollmentCode(parts[1], parts[2])
	if err != nil {
		return "", "", err
	}
	parsed := strings.Split(normalized, ".")
	return parsed[2], parsed[1], nil
}
