package tls

import (
	"bytes"
	"crypto/mlkem"
	"testing"
	"time"
)

func TestSelectRealityAuthKeyShare(t *testing.T) {
	x25519 := bytes.Repeat([]byte{0x5a}, 32)
	mlkemKey := bytes.Repeat([]byte{0xa5}, mlkem.EncapsulationKeySize768)
	hybrid := append(append([]byte(nil), mlkemKey...), x25519...)

	tests := []struct {
		name        string
		shares      []keyShare
		wantX25519  []byte
		wantHybrid  []byte
		wantInvalid bool
	}{
		{
			name:       "hybrid only",
			shares:     []keyShare{{group: X25519MLKEM768, data: hybrid}},
			wantHybrid: x25519,
		},
		{
			name:       "legacy standalone X25519",
			shares:     []keyShare{{group: X25519, data: x25519}},
			wantX25519: x25519,
		},
		{
			name: "prefer standalone X25519 for AuthKey when both are present",
			shares: []keyShare{
				{group: X25519MLKEM768, data: hybrid},
				{group: X25519, data: x25519},
			},
			wantX25519: x25519,
			wantHybrid: x25519,
		},
		{
			name: "duplicate standalone share rejected",
			shares: []keyShare{
				{group: X25519, data: x25519},
				{group: X25519, data: x25519},
			},
			wantInvalid: true,
		},
		{
			name:        "malformed hybrid share rejected",
			shares:      []keyShare{{group: X25519MLKEM768, data: x25519}},
			wantInvalid: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotX25519, gotHybrid, invalid := selectRealityAuthKeyShare(test.shares)
			if invalid != test.wantInvalid {
				t.Fatalf("invalid=%t, want %t", invalid, test.wantInvalid)
			}
			if !bytes.Equal(gotX25519, test.wantX25519) {
				t.Fatalf("X25519 share mismatch: got=%x want=%x", gotX25519, test.wantX25519)
			}
			if !bytes.Equal(gotHybrid, test.wantHybrid) {
				t.Fatalf("hybrid X25519 share mismatch: got=%x want=%x", gotHybrid, test.wantHybrid)
			}
		})
	}
}

func TestApplyPostHandshakeHintsReturnsWhenCacheMissing(t *testing.T) {
	const key = "test:no-post-handshake-hints"
	GlobalPostHandshakeRecordsLens.Delete(key)
	GlobalMaxCSSMsgCount.Delete(key)

	done := make(chan struct{})
	go func() {
		applyPostHandshakeHints(nil, nil, key, "")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("missing fingerprint cache must not block the TLS handshake")
	}
}
