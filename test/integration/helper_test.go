package integration

import (
	"path/filepath"
	"testing"

	"tunnel/internal/config"
)

// newSrvStore 为测试创建一个使用独立临时文件的服务端配置存储，
// 以 cfg 作为初始内容，避免各测试用例之间互相干扰。
func newSrvStore(t *testing.T, cfg config.ServerConfig) *config.Store[config.ServerConfig] {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.json")
	store, err := config.NewStore(path, config.DefaultServerConfig)
	if err != nil {
		t.Fatalf("创建服务端配置存储失败: %v", err)
	}
	if err := store.Set(cfg); err != nil {
		t.Fatalf("写入服务端初始配置失败: %v", err)
	}
	return store
}

// newCliStore 为测试创建一个使用独立临时文件的客户端配置存储。
func newCliStore(t *testing.T, cfg config.ClientConfig) *config.Store[config.ClientConfig] {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.json")
	store, err := config.NewStore(path, config.DefaultClientConfig)
	if err != nil {
		t.Fatalf("创建客户端配置存储失败: %v", err)
	}
	if err := store.Set(cfg); err != nil {
		t.Fatalf("写入客户端初始配置失败: %v", err)
	}
	return store
}
