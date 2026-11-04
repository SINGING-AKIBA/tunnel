package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"tunnel/internal/msg"
)

func TestStoreUpdateSerializesConcurrentFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	store, err := NewStore(path, DefaultServerConfig)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := store.Update(func(cfg *ServerConfig) { cfg.BindPort = 7123 }); err != nil {
			t.Errorf("更新 BindPort 失败: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := store.Update(func(cfg *ServerConfig) { cfg.DashboardPort = 7523 }); err != nil {
			t.Errorf("更新 DashboardPort 失败: %v", err)
		}
	}()
	wg.Wait()

	got := store.Get()
	if got.BindPort != 7123 || got.DashboardPort != 7523 {
		t.Fatalf("并发更新丢失字段: bind=%d dashboard=%d", got.BindPort, got.DashboardPort)
	}
}

func TestClientConfigGetReturnsDeepSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.json")
	store, err := NewStore(path, DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(ClientConfig{Proxies: []*msg.ProxyConf{{Name: "ssh", Type: "tcp", LocalPort: 22}}}); err != nil {
		t.Fatal(err)
	}

	snapshot := store.Get()
	snapshot.Proxies[0].Name = "mutated"
	snapshot.Proxies[0].LocalPort = 9999
	snapshot.Proxies[0] = nil

	got := store.Get()
	if len(got.Proxies) != 1 || got.Proxies[0] == nil {
		t.Fatalf("快照修改影响了 Store 切片: %+v", got.Proxies)
	}
	if got.Proxies[0].Name != "ssh" || got.Proxies[0].LocalPort != 22 {
		t.Fatalf("快照修改影响了 Store 对象: %+v", got.Proxies[0])
	}
}

func TestStoreUpdateFailureDoesNotCommitMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.json")
	store, err := NewStore(path, DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	before := store.Get()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}

	err = store.Update(func(cfg *ClientConfig) {
		cfg.ServerAddr = "changed.example.test"
		cfg.ServerPort = 7001
	})
	if err == nil {
		t.Fatal("目标路径无法替换为配置文件时，Update 必须返回持久化错误")
	}
	after := store.Get()
	if after.ServerAddr != before.ServerAddr || after.ServerPort != before.ServerPort {
		t.Fatalf("持久化失败后内存配置不应提交: before=%+v after=%+v", before, after)
	}
}

func TestStoreSetFailureDoesNotCommitMemory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	store, err := NewStore(path, DefaultServerConfig)
	if err != nil {
		t.Fatal(err)
	}
	before := store.Get()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}

	next := before
	next.BindPort = 7999
	if err := store.Set(next); err == nil {
		t.Fatal("目标路径为目录时，Set 应返回落盘错误")
	}
	if got := store.Get(); got.BindPort != before.BindPort {
		t.Fatalf("落盘失败后内存配置不应改变: before=%d got=%d", before.BindPort, got.BindPort)
	}
}

func TestDefaultServerConfigBindsVhostToLoopback(t *testing.T) {
	cfg := DefaultServerConfig()
	if cfg.VhostBindAddr != "127.0.0.1" {
		t.Fatalf("默认 vhostBindAddr 应仅监听本机，得到 %q", cfg.VhostBindAddr)
	}
}

func TestLegacyServerConfigWithoutVhostBindAddrRemainsCompatible(t *testing.T) {
	var cfg ServerConfig
	if err := json.Unmarshal([]byte(`{"bindAddr":"0.0.0.0","bindPort":7000,"vhostHttpPort":8090}`), &cfg); err != nil {
		t.Fatalf("旧版服务端配置应正常解析: %v", err)
	}
	if cfg.VhostBindAddr != "" {
		t.Fatalf("旧配置未提供的 vhostBindAddr 应保持空值供运行时安全回退，得到 %q", cfg.VhostBindAddr)
	}
}


// TestServerConfigGetReturnsDeepSnapshot 确保 VLESS 节点切片不会通过配置快照泄漏可变引用。
func TestServerConfigGetReturnsDeepSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	store, err := NewStore(path, DefaultServerConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(ServerConfig{VLESSNodes: []VLESSNode{{Name: "primary", UUID: "00000000-0000-4000-8000-000000000001"}}}); err != nil {
		t.Fatal(err)
	}

	snapshot := store.Get()
	snapshot.VLESSNodes[0].Name = "mutated"
	snapshot.VLESSNodes[0].UUID = "changed"

	got := store.Get()
	if len(got.VLESSNodes) != 1 || got.VLESSNodes[0].Name != "primary" ||
		got.VLESSNodes[0].UUID != "00000000-0000-4000-8000-000000000001" {
		t.Fatalf("修改配置快照不应影响 Store: %+v", got.VLESSNodes)
	}
}
