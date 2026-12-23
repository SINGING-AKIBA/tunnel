package wireguard

import (
	"bytes"
	"context"
	"errors"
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

func TestClientReconnect(t *testing.T) {
	for _, phase := range []string{"success", "disconnect", "connect"} {
		t.Run(phase, func(t *testing.T) {
			backend := &fakeClientBackend{}
			client, err := NewClient(backend)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Connect(t.Context(), ClientConfig{}); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("offline")
			wantConnects := 2
			switch phase {
			case "disconnect":
				backend.disconnectErr = failure
				wantConnects = 1
			case "connect":
				backend.connectErr = failure
			}
			err = client.Reconnect(t.Context(), ClientConfig{})
			if backend.connects != wantConnects || backend.disconnects != 1 {
				t.Fatalf("connects=%d disconnects=%d err=%v", backend.connects, backend.disconnects, err)
			}
			if phase != "success" {
				if !errors.Is(err, failure) || client.State() != ClientError || !errors.Is(client.LastError(), failure) {
					t.Fatalf("err=%v state=%s lastErr=%v", err, client.State(), client.LastError())
				}
				backend.disconnectErr, backend.connectErr = nil, nil
				err = client.Reconnect(t.Context(), ClientConfig{})
			}
			if err != nil || client.State() != ClientConnected || client.LastError() != nil {
				t.Fatalf("err=%v state=%s lastErr=%v", err, client.State(), client.LastError())
			}
			if err := client.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := client.Reconnect(t.Context(), ClientConfig{}); !errors.Is(err, ErrClientClosed) {
				t.Fatalf("reconnect after close: %v", err)
			}
		})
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
