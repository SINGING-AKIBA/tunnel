package wireguard

import (
	"context"
	"errors"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type fakeClientBackend struct {
	connectErr    error
	disconnectErr error
	connects      int
	disconnects   int
}

func (b *fakeClientBackend) Connect(context.Context, ClientConfig) error {
	b.connects++
	return b.connectErr
}

func (b *fakeClientBackend) Disconnect(context.Context) error {
	b.disconnects++
	return b.disconnectErr
}

func TestClientLifecycleAndFailureState(t *testing.T) {
	backend := &fakeClientBackend{}
	client, err := NewClient(backend)
	if err != nil {
		t.Fatal(err)
	}
	if client.State() != ClientDisconnected {
		t.Fatal(client.State())
	}
	if err := client.Connect(context.Background(), ClientConfig{}); err != nil {
		t.Fatal(err)
	}
	if client.State() != ClientConnected {
		t.Fatal(client.State())
	}
	if err := client.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.State() != ClientDisconnected {
		t.Fatal(client.State())
	}
	backend.connectErr = errors.New("offline")
	if err := client.Connect(context.Background(), ClientConfig{}); err == nil {
		t.Fatal("expected connect failure")
	}
	if client.State() != ClientError || client.LastError() == nil {
		t.Fatal("expected error state")
	}
}

func TestFileKeyStoreUsesRestrictedAtomicFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.key")
	store, err := NewFileKeyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save("private-key"); err != nil {
		t.Fatal(err)
	}
	value, err := store.Load()
	if err != nil || value != "private-key" {
		t.Fatalf("load %q: %v", value, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		stored, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(stored, []byte("private-key")) {
			t.Fatal("Windows private key must be DPAPI-protected at rest")
		}
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
}


func TestFileKeyStoreMigratesLegacyPlaintextOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DPAPI migration test")
	}
	path := filepath.Join(t.TempDir(), "legacy.key")
	if err := os.WriteFile(path, []byte("legacy-private-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileKeyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	value, err := store.Load()
	if err != nil || value != "legacy-private-key" {
		t.Fatalf("load legacy key %q: %v", value, err)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, []byte("legacy-private-key")) {
		t.Fatal("legacy plaintext key was not migrated to DPAPI storage")
	}
}
