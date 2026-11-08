//go:build windows || darwin

package wireguard

import (
	"testing"
)

func TestNativeAllowedPrefixes(t *testing.T) {
	prefixes, err := nativeAllowedPrefixes([]string{"10.250.0.254/32", "fd00:250::/128"})
	if err != nil {
		t.Fatal(err)
	}
	if len(prefixes) != 2 || prefixes[0].String() != "10.250.0.254/32" || prefixes[1].String() != "fd00:250::/128" {
		t.Fatalf("prefixes = %#v", prefixes)
	}
	if _, err := nativeAllowedPrefixes(nil); err == nil {
		t.Fatal("expected empty allowed ip rejection")
	}
}

func TestNativeMTUUsesWireGuardDefault(t *testing.T) {
	if got := nativeMTU(ClientConfig{}); got != 1420 {
		t.Fatalf("native mtu = %d, want 1420", got)
	}
}
