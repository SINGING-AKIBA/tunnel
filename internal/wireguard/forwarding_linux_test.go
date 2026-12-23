//go:build linux

package wireguard

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
)

type forwardingTestStore struct {
	values    map[string]string
	readError string
	readOnly  string
	writes    []string
}

func (s *forwardingTestStore) Read(path string) (string, error) {
	value, ok := s.values[path]
	if !ok || path == s.readError {
		return "", os.ErrNotExist
	}
	return value, nil
}

func (s *forwardingTestStore) Write(path, value string) error {
	s.writes = append(s.writes, path+"="+value)
	if path == s.readOnly {
		return os.ErrPermission
	}
	s.values[path] = value
	return nil
}

func TestLinuxForwardingWritesOnlyChangedSysctls(t *testing.T) {
	const v4 = "/proc/sys/net/ipv4/ip_forward"
	const v6 = "/proc/sys/net/ipv6/conf/all/forwarding"
	for _, tt := range []struct {
		name, initial4, initial6, readError, readOnly string
		wantErr                                       error
		wantWrites                                    []string
	}{
		{"IPv4 already enabled on read-only mount", "1", "", "", v4, nil, nil},
		{"dual stack already enabled", "1", "1", "", v6, nil, nil},
		{"enable and restore only IPv6", "1", "0", "", v4, nil, []string{v6 + "=1", v6 + "=0"}},
		{"enable and restore only IPv4", "0", "1", "", v6, nil, []string{v4 + "=1", v4 + "=0"}},
		{"read fails before changes", "0", "0", v6, "", os.ErrNotExist, nil},
		{"first write fails", "0", "0", "", v4, os.ErrPermission, []string{v4 + "=1"}},
		{"second write fails", "0", "0", "", v6, os.ErrPermission, []string{v4 + "=1", v6 + "=1", v4 + "=0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := &forwardingTestStore{
				values: map[string]string{v4: tt.initial4}, readError: tt.readError, readOnly: tt.readOnly,
			}
			if tt.initial6 != "" {
				store.values[v6] = tt.initial6
			}
			f, err := NewLinuxForwardingWithStore(store)
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := f.Apply(context.Background(), tt.initial6 != "")
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Apply: %v, want %v", err, tt.wantErr)
			}
			if err == nil {
				if store.values[v4] != "1" || (tt.initial6 != "" && store.values[v6] != "1") {
					t.Fatalf("forwarding not enabled: %v", store.values)
				}
				if err := snapshot.Restore(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(store.writes, tt.wantWrites) {
				t.Fatalf("writes: %v, want %v", store.writes, tt.wantWrites)
			}
			if store.values[v4] != tt.initial4 || store.values[v6] != tt.initial6 {
				t.Fatalf("forwarding not restored: %v", store.values)
			}
		})
	}
}
