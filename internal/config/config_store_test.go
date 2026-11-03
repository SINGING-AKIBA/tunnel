package config

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"tunnel/internal/msg"
)

func newTestClientStore(t *testing.T) *Store[ClientConfig] {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.json")
	store, err := NewStore(path, DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestGetReturnsDeepSnapshot(t *testing.T) {
	store := newTestClientStore(t)
	if err := store.Update(func(c *ClientConfig) {
		c.Proxies = []*msg.ProxyConf{{Name: "original", Enabled: true}}
	}); err != nil {
		t.Fatal(err)
	}

	snapshot := store.Get()
	snapshot.Proxies[0].Name = "mutated"
	snapshot.Proxies[0].Enabled = false
	snapshot.Proxies = append(snapshot.Proxies, &msg.ProxyConf{Name: "extra"})

	got := store.Get()
	if len(got.Proxies) != 1 || got.Proxies[0].Name != "original" || !got.Proxies[0].Enabled {
		t.Fatalf("store state was mutated through snapshot: %+v", got.Proxies)
	}
}

func TestConcurrentUpdatesDoNotOverwrite(t *testing.T) {
	store := newTestClientStore(t)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := store.Update(func(c *ClientConfig) { c.ServerPort = 7100 }); err != nil {
			t.Errorf("update server port: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := store.Update(func(c *ClientConfig) { c.DashboardPort = 7401 }); err != nil {
			t.Errorf("update dashboard port: %v", err)
		}
	}()
	wg.Wait()

	got := store.Get()
	if got.ServerPort != 7100 || got.DashboardPort != 7401 {
		t.Fatalf("concurrent updates lost a field: server=%d dashboard=%d", got.ServerPort, got.DashboardPort)
	}
}

func TestFailedPersistenceDoesNotCommitMemory(t *testing.T) {
	store := newTestClientStore(t)
	before := store.Get()

	// A directory cannot be replaced by the temporary config file rename.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "as-directory"), 0o755); err != nil {
		t.Fatal(err)
	}
	store.path = filepath.Join(dir, "as-directory")
	if err := store.Update(func(c *ClientConfig) { c.ServerPort = 7999 }); err == nil {
		t.Fatal("expected persistence error")
	}
	if got := store.Get(); got.ServerPort != before.ServerPort {
		t.Fatalf("memory changed despite persistence failure: got %d want %d", got.ServerPort, before.ServerPort)
	}
}
