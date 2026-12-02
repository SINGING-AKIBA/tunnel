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
	plain, legacy, err := unprotectKeyMaterial(data)
	if err != nil {
		return "", fmt.Errorf("decrypt stored private key: %w", err)
	}
	value := strings.TrimSpace(string(plain))
	if value == "" {
		return "", errors.New("stored private key is empty")
	}
	if legacy {
		if err := s.Save(value); err != nil {
			return "", fmt.Errorf("migrate legacy plaintext private key to protected storage: %w", err)
		}
	}
	return value, nil
}

func (s *FileKeyStore) Save(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return errors.New("private key is empty")
	}
	protected, err := protectKeyMaterial([]byte(value))
	if err != nil {
		return fmt.Errorf("protect private key: %w", err)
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
	if _, err := f.Write(protected); err != nil {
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
