package wireguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type KeyStore interface {
	Load() (string, error)
	Save(string) error
	Delete() error
}

type FileKeyStore struct {
	path string
}

func NewFileKeyStore(path string) (*FileKeyStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("key store path is required")
	}
	return &FileKeyStore{path: path}, nil
}

func (s *FileKeyStore) Load() (string, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", errors.New("stored private key is empty")
	}
	return value, nil
}

func (s *FileKeyStore) Save(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return errors.New("private key is empty")
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteString(value + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("replace key store: %w", err)
	}
	return nil
}

func (s *FileKeyStore) Delete() error {
	if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
