package wireguard

import (
	"net/netip"
	"testing"
)

func TestResolveNativeEndpoint(t *testing.T) {
	for _, endpoint := range []string{"localhost:51820", "127.0.0.1:51820", "[::1]:51820"} {
		resolved, err := ResolveNativeEndpoint(t.Context(), endpoint)
		if err != nil {
			t.Fatal(err)
		}
		got, err := netip.ParseAddrPort(resolved)
		if err != nil || !got.Addr().IsLoopback() || got.Port() != 51820 {
			t.Fatalf("%s resolved to %q (%v)", endpoint, resolved, err)
		}
	}
	for _, bad := range []string{"localhost", ":51820", "127.0.0.1:0", "0.0.0.0:1234", "[::]:51820", "localhost:65536", "localhost:53\nreplace_peers=true"} {
		if _, err := ResolveNativeEndpoint(t.Context(), bad); err == nil {
			t.Fatalf("accepted invalid endpoint %q", bad)
		}
	}
}
