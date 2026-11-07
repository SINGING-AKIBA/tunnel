//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type ResolverBackend struct {
	path string
}

func NewFileResolverBackend(path string) (*ResolverBackend, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("resolver path is required")
	}
	return &ResolverBackend{path: path}, nil
}

func (r *ResolverBackend) Apply(ctx context.Context, servers []netip.Addr) (NetworkSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(servers) == 0 || len(servers) > 4 {
		return nil, errors.New("resolver requires 1-4 DNS servers")
	}
	for _, server := range servers {
		if !server.IsValid() {
			return nil, fmt.Errorf("invalid DNS server %q", server)
		}
	}
	info, err := os.Lstat(r.path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if info != nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to replace symlink resolver path %q", r.path)
	}
	var original []byte
	existed := info != nil
	mode := os.FileMode(0o644)
	if existed {
		original, err = os.ReadFile(r.path)
		if err != nil {
			return nil, err
		}
		mode = info.Mode().Perm()
	}
	var builder strings.Builder
	builder.WriteString("# managed by tunnel; restored on disconnect\n")
	for _, server := range servers {
		builder.WriteString("nameserver ")
		builder.WriteString(server.String())
		builder.WriteByte('\n')
	}
	if err := atomicReplaceText(r.path, builder.String(), mode); err != nil {
		return nil, err
	}
	return &resolverSnapshot{path: r.path, original: original, existed: existed, mode: mode}, nil
}

type resolverSnapshot struct {
	path     string
	original []byte
	existed  bool
	mode     os.FileMode
}

func (s *resolverSnapshot) Restore(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.existed {
		if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return atomicReplaceText(s.path, string(s.original), s.mode)
}

func atomicReplaceText(path, content string, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.WriteString(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
