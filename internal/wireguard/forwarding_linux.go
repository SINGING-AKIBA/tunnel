//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

type SysctlStore interface {
	Read(string) (string, error)
	Write(string, string) error
}

type fileSysctlStore struct{}

func (fileSysctlStore) Read(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func (fileSysctlStore) Write(path, value string) error {
	return os.WriteFile(path, []byte(value+"\n"), 0o644)
}

type LinuxForwarding struct{ store SysctlStore }

func NewLinuxForwarding() *LinuxForwarding { return &LinuxForwarding{store: fileSysctlStore{}} }

func NewLinuxForwardingWithStore(store SysctlStore) (*LinuxForwarding, error) {
	if store == nil {
		return nil, errors.New("sysctl store is required")
	}
	return &LinuxForwarding{store: store}, nil
}

func (f *LinuxForwarding) Apply(ctx context.Context, enableIPv6 bool) (NetworkSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	paths := []string{"/proc/sys/net/ipv4/ip_forward"}
	if enableIPv6 {
		paths = append(paths, "/proc/sys/net/ipv6/conf/all/forwarding")
	}
	previous := make(map[string]string, len(paths))
	for _, path := range paths {
		value, err := f.store.Read(path)
		if err != nil {
			return nil, fmt.Errorf("read forwarding sysctl %s: %w", path, err)
		}
		previous[path] = value
	}
	for _, path := range paths {
		if err := f.store.Write(path, "1"); err != nil {
			for restorePath, restoreValue := range previous {
				_ = f.store.Write(restorePath, restoreValue)
			}
			return nil, fmt.Errorf("enable forwarding sysctl %s: %w", path, err)
		}
	}
	return &sysctlSnapshot{store: f.store, values: previous}, nil
}

type sysctlSnapshot struct {
	store  SysctlStore
	values map[string]string
}

func (s *sysctlSnapshot) Restore(ctx context.Context) error {
	for path, value := range s.values {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.store.Write(path, value); err != nil {
			return fmt.Errorf("restore forwarding sysctl %s: %w", path, err)
		}
	}
	return nil
}
