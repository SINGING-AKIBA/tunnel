//go:build windows

package wireguard

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestWindowsTunnelWaitsForUsableSource(t *testing.T) {
	type row = winipcfg.MibUnicastIPAddressRow
	synctest.Test(t, func(t *testing.T) {
		n := 0
		err := waitWindowsSource(t.Context(), func() (*row, error) {
			n++
			switch n {
			case 1:
				return nil, windows.ERROR_NOT_FOUND
			case 2:
				return &row{DadState: winipcfg.DadStateTentative}, nil
			default:
				return &row{DadState: winipcfg.DadStatePreferred}, nil
			}
		})
		if err != nil || n != 3 {
			t.Fatal(n, err)
		}
		err = waitWindowsSource(t.Context(), func() (*row, error) {
			return &row{DadState: winipcfg.DadStateTentative}, nil
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	})
	for _, entry := range []row{
		{DadState: winipcfg.DadStateDuplicate},
		{DadState: winipcfg.DadStatePreferred, SkipAsSource: true},
		{DadState: winipcfg.DadStateInvalid},
	} {
		if err := waitWindowsSource(t.Context(), func() (*row, error) { return &entry, nil }); err == nil {
			t.Fatal("unusable source accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := waitWindowsSource(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
