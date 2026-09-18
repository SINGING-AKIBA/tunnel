// Package config 定义服务端与客户端的配置结构，支持 JSON 文件持久化，
// 以及通过 Web 面板在运行时修改并落盘（热更新）。
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"tunnel/internal/msg"
)

// ============================================================
// 服务端配置
// ============================================================

// ServerConfig 服务端运行参数。
type ServerConfig struct {
	BindAddr    string `json:"bindAddr"`    // 客户端连接监听地址，默认 0.0.0.0
	BindPort    int    `json:"bindPort"`    // 客户端连接监听端口，默认 7000
	DashboardPort int  `json:"dashboardPort"` // Web 面板端口，默认 7500
	DashboardUser string `json:"dashboardUser"` // 面板用户名
	DashboardPwd  string `json:"dashboardPwd"`  // 面板密码
	Token       string `json:"token"`       // 客户端接入令牌，空表示不校验
	SubDomainHost string `json:"subDomainHost"` // 子域名根域，如 example.com
	AllowPorts  string `json:"allowPorts"`  // 允许的远端端口范围，如 "2000-3000,4000"
	MaxPortsPerClient int `json:"maxPortsPerClient"` // 单客户端最大隧道数，0 不限
	LogLevel    string `json:"logLevel"`

	// VhostHTTPPort HTTP 域名路由监听端口，默认 80；0 表示不启用
	VhostHTTPPort int `json:"vhostHttpPort"`
	// VhostHTTPSPort HTTPS 域名路由监听端口，默认 443；0 表示不启用。
	// 按 TLS ClientHello 的 SNI 路由，密文原样透传给内网服务（服务端不终止 TLS）。
	VhostHTTPSPort int `json:"vhostHttpsPort"`
}

// DefaultServerConfig 返回带默认值的服务端配置。
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		BindAddr:          "0.0.0.0",
		BindPort:          7000,
		DashboardPort:     7500,
		DashboardUser:     "admin",
		DashboardPwd:      "admin",
		Token:             "",
		SubDomainHost:     "",
		AllowPorts:        "",
		MaxPortsPerClient: 0,
		LogLevel:          "info",
		VhostHTTPPort:     80,
		VhostHTTPSPort:    443,
	}
}

// ============================================================
// 客户端配置
// ============================================================

// ClientConfig 客户端运行参数。
type ClientConfig struct {
	ServerAddr    string          `json:"serverAddr"`    // 服务端地址
	ServerPort    int             `json:"serverPort"`    // 服务端 bindPort
	Token         string          `json:"token"`         // 接入令牌
	DashboardPort int             `json:"dashboardPort"` // 本地 Web 面板端口，默认 7400
	DashboardUser string          `json:"dashboardUser"`
	DashboardPwd  string          `json:"dashboardPwd"`
	LogLevel      string          `json:"logLevel"`
	Proxies       []*msg.ProxyConf `json:"proxies"`      // 端口映射列表
}

// DefaultClientConfig 返回带默认值的客户端配置。
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    7000,
		Token:         "",
		DashboardPort: 7400,
		DashboardUser: "admin",
		DashboardPwd:  "admin",
		LogLevel:      "info",
		Proxies:       []*msg.ProxyConf{},
	}
}

// ============================================================
// 文件读写（带锁，支持热更新落盘）
// ============================================================

// Store 泛型配置存储，封装文件路径与读写锁。
type Store[T any] struct {
	path string
	mu   sync.RWMutex
	cfg  T
	def  func() T
}

// NewStore 创建一个配置存储；若文件存在则加载，否则使用默认值。
func NewStore[T any](path string, def func() T) (*Store[T], error) {
	s := &Store[T]{path: path, def: def, cfg: def()}
	if err := s.Load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Path 返回配置文件路径。
func (s *Store[T]) Path() string { return s.path }

// Load 从磁盘读取配置；文件不存在时保留默认值。
func (s *Store[T]) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 使用默认值
		}
		return err
	}
	var cfg T
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	s.cfg = cfg
	return nil
}

// Get 返回当前配置副本。
func (s *Store[T]) Get() T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	// 浅拷贝结构体；切片字段由调用方注意只读使用
	return s.cfg
}

// Set 更新配置并立即落盘（热更新）。
func (s *Store[T]) Set(cfg T) error {
	if err := saveToFile(s.path, cfg); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	return nil
}

// Update 在锁内对配置执行修改函数，然后落盘。
func (s *Store[T]) Update(fn func(*T)) error {
	s.mu.Lock()
	tmp := s.cfg
	fn(&tmp)
	s.mu.Unlock()
	return s.Set(tmp)
}

// saveToFile 原子写入：先写临时文件再 rename，避免中途崩溃损坏配置。
func saveToFile(path string, v any) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SaveConfig 对外暴露的保存入口，用于面板保存配置。
func SaveConfig(path string, v any) error { return saveToFile(path, v) }
