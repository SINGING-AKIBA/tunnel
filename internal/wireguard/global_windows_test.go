//go:build windows

package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"testing"

	"inet.af/wf"
)

func windowsTestPlan(t *testing.T) GlobalPlan {
	t.Helper()
	p, err := BuildGlobalPlan(GlobalPolicy{
		InterfaceName: "TunnelTest", Endpoint: "198.51.100.18:51820", IPv4Tunnel: true,
		DNSServers: []string{"1.1.1.1"}, KillSwitch: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWindowsGlobalRouteCoverage(t *testing.T) {
	p := windowsTestPlan(t)
	control := netip.MustParseAddrPort("203.0.113.55:7000")
	prefixes, err := windowsGlobalPrefixes(p, control)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "192.168.0.1", "198.51.100.17", "198.51.100.19", "203.0.113.54", "203.0.113.56", "127.0.0.1", "198.51.100.18", "203.0.113.55", "224.0.0.1", "::1"} {
		addr := netip.MustParseAddr(ip)
		want := addr.Is4() && addr.IsGlobalUnicast() && addr != p.Endpoint.Addr() && addr != control.Addr()
		got := slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
		if got != want {
			t.Errorf("VPN route for %s = %v", addr, got)
		}
	}
	for _, bad := range []func(*GlobalPlan){
		func(p *GlobalPlan) { p.KillSwitch = false },
		func(p *GlobalPlan) { p.Routes[2].Block = false },
		func(p *GlobalPlan) { p.DNSServers = nil },
		func(p *GlobalPlan) { p.DNSServers[0] = p.Endpoint.Addr() },
		func(p *GlobalPlan) { p.DNSServers[0] = netip.IPv6Loopback() },
	} {
		unsafePlan := windowsTestPlan(t)
		bad(&unsafePlan)
		if _, err := windowsGlobalPrefixes(unsafePlan, control); err == nil {
			t.Fatal("unsafe policy accepted")
		}
	}
}

func TestWindowsGlobalRulesRestrictByProcessAndPort(t *testing.T) {
	p := windowsTestPlan(t)
	control := netip.MustParseAddrPort("203.0.113.55:7000")
	rules := windowsGlobalRules(77, "test.exe", p, control)
	var blocks, exceptions int
	for _, r := range rules {
		if r.Persistent || r.HardAction && r.Action == wf.ActionPermit {
			t.Fatal("persistent filter or unconditional allow")
		}
		if r.Action == wf.ActionBlock && len(r.Conditions) == 0 {
			blocks++
		}
		conditions := map[wf.FieldID]any{}
		for _, c := range r.Conditions {
			conditions[c.Field] = c.Value
		}
		if conditions[wf.FieldALEAppID] != nil {
			exceptions++
			want, proto := p.Endpoint, wf.IPProtoUDP
			if conditions[wf.FieldIPProtocol] == wf.IPProtoTCP {
				want, proto = control, wf.IPProtoTCP
			}
			if conditions[wf.FieldALEAppID] != "test.exe" || conditions[wf.FieldIPRemotePort] != want.Port() || conditions[wf.FieldIPRemoteAddress] != want.Addr() || conditions[wf.FieldIPProtocol] != proto {
				t.Fatal("unscoped process exception")
			}
		}
		if r.Action == wf.ActionPermit && (r.Layer == wf.LayerALEAuthConnectV6 || r.Layer == wf.LayerALEAuthRecvAcceptV6) && conditions[wf.FieldFlags] != wf.ConditionFlagIsLoopback {
			t.Fatal("unexpected IPv6 permit")
		}
	}
	if blocks != 4 || exceptions != 2 {
		t.Fatalf("blocks=%d exceptions=%d", blocks, exceptions)
	}
}

// Opt in to checking the installed Windows WFP schema. This only enumerates
// field metadata and does not create any filters, adapters or routes.
func TestWindowsGlobalWFPFields(t *testing.T) {
	if os.Getenv("TUNNEL_TEST_WFP_SCHEMA") != "1" {
		t.Skip("set TUNNEL_TEST_WFP_SCHEMA=1 to check local WFP layer metadata")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	appID, err := wf.AppID(exe)
	if err != nil || appID == "" {
		t.Fatal("cannot resolve process ID for WFP", err)
	}
	session, err := wf.New(&wf.Options{Dynamic: true})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	layers, err := session.Layers()
	if err != nil {
		t.Fatal(err)
	}
	fields := make(map[wf.LayerID]map[wf.FieldID]reflect.Type)
	for _, layer := range layers {
		fields[layer.ID] = make(map[wf.FieldID]reflect.Type)
		for _, field := range layer.Fields {
			fields[layer.ID][field.ID] = field.Type
		}
	}
	for _, r := range windowsGlobalRules(77, appID, windowsTestPlan(t), netip.MustParseAddrPort("203.0.113.55:7000")) {
		if fields[r.Layer] == nil {
			t.Errorf("missing layer %v", r.Layer)
		}
		for _, c := range r.Conditions {
			want := fields[r.Layer][c.Field]
			if want == nil || !reflect.TypeOf(c.Value).ConvertibleTo(want) {
				t.Errorf("%v %v: value %T, WFP wants %v", r.Layer, c.Field, c.Value, want)
			}
		}
	}
}

func TestWindowsGlobalRollback(t *testing.T) {
	for _, fail := range []int{-1, 0, 1, 2, 3, 4} {
		var live []int
		var n int
		do := func() (func() error, error) {
			i := n
			n++
			if i == fail {
				return nil, errors.New("injected failure")
			}
			live = append(live, i)
			return func() error {
				if len(live) == 0 || live[len(live)-1] != i {
					t.Fatal("rollback out of order")
				}
				live = live[:len(live)-1]
				return nil
			}, nil
		}
		snapshot, err := applyWindowsSteps(t.Context(), []windowsStep{do, do, do, do, do})
		if (err != nil) != (fail >= 0) {
			t.Fatal("unexpected result", err)
		}
		if err == nil {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err = snapshot.Restore(ctx); err != nil {
				t.Fatal(err)
			}
			if err = snapshot.Restore(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if len(live) > 0 {
			t.Errorf("step %d left %+v", fail, live)
		}
	}
}

func TestWindowsGlobalRestoreRetriesOnlyPendingSteps(t *testing.T) {
	var calls []string
	var attempts int
	s := &windowsGlobalSnapshot{undo: []func() error{
		func() error { calls = append(calls, "WFP"); return nil },
		func() error {
			calls = append(calls, "route")
			attempts++
			if attempts <= 2 {
				return errors.New("busy")
			}
			return nil
		},
		func() error { calls = append(calls, "DNS"); return nil },
	}}
	if err := s.Restore(t.Context()); err == nil {
		t.Fatal("restore failure not reported")
	}
	if err := s.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"DNS", "route", "route", "WFP", "route"}) {
		t.Fatal(calls)
	}
}
