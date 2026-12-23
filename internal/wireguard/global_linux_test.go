//go:build linux

package wireguard

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type linuxGlobalRestoreFunc func() error

func (f linuxGlobalRestoreFunc) Restore(context.Context) error { return f() }

func TestLinuxGlobalRestoreRetriesOnlyPendingSteps(t *testing.T) {
	var calls []string
	busy := errors.New("busy")
	step := func(name string, failures int) NetworkSnapshot {
		done := false
		return linuxGlobalRestoreFunc(func() error {
			calls = append(calls, name)
			if done {
				// A second nft delete fails once the table has been removed.
				return errors.New(name + " already removed")
			}
			if failures > 0 {
				failures--
				return busy
			}
			done = true
			return nil
		})
	}
	s := &linuxGlobalSnapshot{snapshots: []NetworkSnapshot{
		step("routes", 2), step("DNS", 1), step("nft", 0),
	}}
	for i, want := range []error{busy, busy, nil, nil} {
		if err := s.Restore(t.Context()); !errors.Is(err, want) {
			t.Fatalf("restore %d returned %v, want %v (calls %v)", i+1, err, want, calls)
		}
	}
	if !slices.Equal(calls, []string{"nft", "DNS", "routes", "DNS", "routes", "routes"}) {
		t.Fatalf("unexpected restore order: %v", calls)
	}
}
