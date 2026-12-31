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

func TestLinuxGlobalBypassLAN(t *testing.T) {
	p := lanTestPlan(t)
	specs, err := linuxGlobalRouteSpecs(p)
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]bool{
		"192.168.1.34": false, "10.0.0.9": false, "172.18.99.99": false,
		"192.168.1.80": false, "192.168.1.81": false,
		"192.168.1.1": true, "1.1.1.1": true, "8.8.8.8": true,
	} {
		addr := netip.MustParseAddr(raw)
		got := false
		for _, spec := range specs {
			if !spec.EndpointBypass && !spec.Block && spec.Prefix.Contains(addr) {
				got = true
			}
		}
		if got != want {
			t.Errorf("VPN route for %s = %v", raw, got)
		}
	}
	lan := p.directLAN(p.Control.Addr())
	script := buildKillSwitchScript("test", "wg0", p.Endpoint, lan...)
	first := strings.Index(script, "guard ip daddr "+lan[0].String()+" accept")
	for _, rule := range []string{"guard tcp dport 53 drop", "guard udp dport 53 drop"} {
		if index := strings.Index(script, rule); index < 0 || index >= first || index >= strings.Index(script, "ct state established,related accept") {
			t.Fatal("missing DNS guard before LAN allow", script)
		}
	}
	if strings.Contains(script, "hook input") || !strings.Contains(script, "guard counter drop") {
		t.Fatal(script)
	}
}

func mustEndpoint(value string) netip.AddrPort {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil {
		panic(err)
	}
	return endpoint
}
