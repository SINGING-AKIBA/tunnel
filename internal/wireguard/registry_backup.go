package wireguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Backup writes a consistent registry snapshot to path using an atomic 0600
// replacement. The output contains control-plane state only; device private
// keys are never part of the registry.
func (r *Registry) Backup(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("wireguard backup path is required")
	}
	r.mu.RLock()
	data, err := json.MarshalIndent(r.state, "", "  ")
	r.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("encode wireguard backup: %w", err)
	}
	if err := writeRegistryState(path, data); err != nil {
		return fmt.Errorf("write wireguard backup: %w", err)
	}
	return nil
}

func writeRegistryState(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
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
