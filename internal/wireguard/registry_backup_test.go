package wireguard

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRegistryBackupRoundTrip(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	backupPath := filepath.Join(t.TempDir(), "backup", "state.json")
	registry, err := NewRegistry(statePath, "10.250.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	created, err := registry.CreateDevice("user-1", "device-1", testPublicKeyFor("backup"))
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Backup(backupPath); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("backup mode = %o, want 600", mode)
		}
	}

	restored, err := NewRegistry(backupPath, "10.250.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := restored.Get(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PublicKey != created.PublicKey || got.Address4 != created.Address4 {
		t.Fatalf("restored device = %#v, want %#v", got, created)
	}
}

func TestRegistryBackupRequiresPath(t *testing.T) {
	registry, err := NewRegistry("", "10.250.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Backup(" "); err == nil {
		t.Fatal("expected missing backup path rejection")
	}
}
