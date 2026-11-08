//go:build linux

package wireguard

import "testing"

func TestParseClientNetworkConfiguration(t *testing.T) {
	allowed, err := parseAllowedNetworks([]string{"0.0.0.0/0", "::/0"})
	if err != nil || len(allowed) != 2 {
		t.Fatalf("allowed networks: %+v %v", allowed, err)
	}
	if _, err := parseAllowedNetworks(nil); err == nil {
		t.Fatal("expected empty allowed ip rejection")
	}
	address, err := parseLinkAddress("10.240.0.2/32")
	if err != nil || address.IPNet.IP.String() != "10.240.0.2" {
		t.Fatalf("address: %+v %v", address, err)
	}
}
