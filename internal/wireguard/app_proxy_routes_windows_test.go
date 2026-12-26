//go:build windows

package wireguard

import (
	"context"
	"errors"
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestAppProxyWindowsMTU(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		before, active, external, final uint32
		failRoute                       bool
	}{
		{"connect and restore", 65535, 1420, 0, 65535, false},
		{"route failure rolls back", 65535, 1420, 0, 65535, true},
		{"keep a smaller link MTU", 1320, 1320, 0, 1320, false},
		{"respect later administrator changes", 65535, 1420, 1350, 1350, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := winipcfg.MibIPInterfaceRow{NLMTU: tc.before, Metric: 17, UseAutomaticMetric: true}
			step := appProxyMTUStep(func() (*winipcfg.MibIPInterfaceRow, error) { v := row; return &v, nil }, func(v *winipcfg.MibIPInterfaceRow) error {
				row = *v
				return nil
			})
			routeErr := errors.New("simulated route failure")
			snapshot, err := applyWindowsSteps(t.Context(), []windowsStep{step, func() (func() error, error) {
				if row.NLMTU != tc.active || row.Metric != 17 || !row.UseAutomaticMetric {
					t.Fatalf("unexpected interface settings: MTU=%d metric=%d auto=%t", row.NLMTU, row.Metric, row.UseAutomaticMetric)
				}
				if tc.failRoute {
					return nil, routeErr
				}
				return nil, nil
			}})
			if tc.failRoute {
				if !errors.Is(err, routeErr) || snapshot != nil || row.NLMTU != tc.before {
					t.Fatalf("rollback failed: %v, mtu=%d", err, row.NLMTU)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			row.Metric = 43
			if tc.external != 0 {
				row.NLMTU = tc.external
			}
			for range 2 {
				if err := snapshot.Restore(context.Background()); err != nil {
					t.Fatal(err)
				}
				if row.NLMTU != tc.final || row.Metric != 43 {
					t.Fatalf("restored MTU=%d metric=%d", row.NLMTU, row.Metric)
				}
			}
		})
	}
}
