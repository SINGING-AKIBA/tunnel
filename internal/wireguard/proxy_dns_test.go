package wireguard

import (
	"context"
	"net"
	"testing"
)

func TestProxyDNSUsesConfiguredServersAndTransport(t *testing.T) {
	var got string
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		got = network + " " + address
		return nil, net.ErrClosed
	}
	r, err := proxyResolver([]string{"192.0.2.1", "192.0.2.2"}, dial)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ transport, want string }{{"udp", "udp4 192.0.2.1:53"}, {"tcp", "tcp4 192.0.2.2:53"}} {
		_, _ = r.Dial(t.Context(), tt.transport, "192.168.1.1:53")
		if got != tt.want {
			t.Fatalf("got %q want %q", got, tt.want)
		}
	}
	if _, err := proxyResolver([]string{"localhost"}, dial); err == nil {
		t.Fatal("invalid resolver accepted")
	}
}
