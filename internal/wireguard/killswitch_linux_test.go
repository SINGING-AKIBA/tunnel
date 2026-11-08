//go:build linux

package wireguard

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestKillSwitchScriptAllowsEndpointAndBlocksOtherOutput(t *testing.T) {
	script := buildKillSwitchScript("tunnel_killswitch", "wg0", mustEndpoint("198.51.100.10:51820"))
	for _, want := range []string{
		`oifname "wg0" accept`,
		`oifname "lo" accept`,
		"ct state established,related accept",
		"ip daddr 198.51.100.10 udp dport 51820 accept",
		"counter drop",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q: %s", want, script)
		}
	}
}

func TestKillSwitchRestoreUsesDeleteTable(t *testing.T) {
	var args []string
	runner := func(_ context.Context, got []string, _ string) error {
		args = append([]string(nil), got...)
		return nil
	}
	manager, err := NewLinuxKillSwitchManagerWithRunner(runner)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := manager.Apply(context.Background(), LinuxKillSwitchConfig{
		InterfaceName: "wg0",
		Endpoint:      "198.51.100.10:51820",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(args) != 4 || args[0] != "delete" || args[1] != "table" || args[3] != "tunnel_killswitch" {
		t.Fatalf("unexpected restore args: %v", args)
	}
}

func mustEndpoint(value string) netip.AddrPort {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil {
		panic(err)
	}
	return endpoint
}
