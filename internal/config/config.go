// Package config 定义服务端与客户端的配置结构，支持 JSON 文件持久化，
// 以及通过 Web 面板在运行时修改并落盘（热更新）。
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"tunnel/internal/log"
	"tunnel/internal/msg"
)

// ============================================================
// 服务端配置
// ============================================================

// WireGuardEgressPolicy 保存管理员明确批准的应用端口、DNS 解析器与网络范围。
type WireGuardEgressPolicy struct {
	TCP       string `json:"tcp"`
	UDP       string `json:"udp"`
	DNS       string `json:"dns,omitempty"`
	WireGuard string `json:"wireguard"`
	WAN       string `json:"wan"`
	Pool      string `json:"pool"`
	// Older saved policies were approved only for DOCKER-USER.
	Standalone bool `json:"standalone,omitempty"`
	// 空值保持旧版 iptables 策略语义。区域和对象摘要只由服务端探测并写入。
	FirewalldIn      string `json:"firewalldIn,omitempty"`
	FirewalldOut     string `json:"firewalldOut,omitempty"`
	FirewalldOwnZone bool   `json:"firewalldOwnZone,omitempty"`
	FirewalldDigest  string `json:"firewalldDigest,omitempty"`
}

// ServerConfig 服务端运行参数。
type ServerConfig struct {
	BindAddr           string `json:"bindAddr"`      // 客户端连接监听地址，默认 0.0.0.0
	BindPort           int    `json:"bindPort"`      // 客户端连接监听端口，默认 7000
	DashboardPort      int    `json:"dashboardPort"` // Web 面板端口，默认 7500
	DashboardUser      string `json:"dashboardUser"` // 面板用户名
	DashboardPwd       string `json:"dashboardPwd"`  // 面板密码
	Token              string `json:"token"`         // 客户端接入令牌，空表示不校验
	ControlTLSCertPath string `json:"controlTLSCertPath,omitempty"`
	ControlTLSKeyPath  string `json:"controlTLSKeyPath,omitempty"`
	// 公网诊断仅在配置 HTTPS 地址后启用。可直接使用证书，或由本机反向代理终止 TLS。
	MCPPublicURL      string `json:"mcpPublicURL,omitempty"`
	MCPTLSCertPath    string `json:"mcpTLSCertPath,omitempty"`
	MCPTLSKeyPath     string `json:"mcpTLSKeyPath,omitempty"`
	MCPProxyPort      int    `json:"mcpProxyPort,omitempty"`
	SubDomainHost     string `json:"subDomainHost"`     // 子域名根域，如 example.com
	AllowPorts        string `json:"allowPorts"`        // 允许的远端端口范围，如 "2000-3000,4000"
	MaxPortsPerClient int    `json:"maxPortsPerClient"` // 单客户端最大隧道数，0 不限
	LogLevel          string `json:"logLevel"`

	// DashboardAddr 面板监听地址，默认 127.0.0.1（只监听本机）。
	// 刻意与 BindAddr 解耦：面板是管理入口，跟客户端接入端口一起暴露到
	// 公网等于把管理后台挂到公网上。
	DashboardAddr string `json:"dashboardAddr"`
	// VhostBindAddr 域名路由监听地址，默认只监听本机，交由本机 Nginx 接入。
	VhostBindAddr string `json:"vhostBindAddr"`

	// VhostHTTPPort HTTP 域名路由监听端口；0 表示不启用。
	// 默认 0 而非 80：非 root 绑不上，且会与同机 nginx 抢端口，
	// 失败时只有一条 WARN，排查时看不出根因。
	VhostHTTPPort int `json:"vhostHttpPort"`
	// VhostHTTPSPort HTTPS 域名路由监听端口；0 表示不启用。
	// 按 TLS ClientHello 的 SNI 路由，密文原样透传给内网服务（服务端不终止 TLS）。
	VhostHTTPSPort int `json:"vhostHttpsPort"`

	// WireGuard 控制面状态与地址池。空地址池表示不启用对应地址族。
	WireGuardStatePath        string                `json:"wireguardStatePath,omitempty"`
	WireGuardIPv4Pool         string                `json:"wireguardIPv4Pool,omitempty"`
	WireGuardIPv6Pool         string                `json:"wireguardIPv6Pool,omitempty"`
	WireGuardInterface        string                `json:"wireguardInterface,omitempty"`
	WireGuardPrivateKeyPath   string                `json:"wireguardPrivateKeyPath,omitempty"`
	WireGuardListenPort       int                   `json:"wireguardListenPort,omitempty"`
	WireGuardEndpoint         string                `json:"wireguardEndpoint,omitempty"`
	WireGuardIPv4Address      string                `json:"wireguardIPv4Address,omitempty"`
	WireGuardIPv6Address      string                `json:"wireguardIPv6Address,omitempty"`
	WireGuardWANInterface     string                `json:"wireguardWANInterface,omitempty"`
	WireGuardEnableForwarding bool                  `json:"wireguardEnableForwarding,omitempty"`
	WireGuardEnableNAT        bool                  `json:"wireguardEnableNAT,omitempty"`
	WireGuardEnableIPv6       bool                  `json:"wireguardEnableIPv6,omitempty"`
	WireGuardEgress           WireGuardEgressPolicy `json:"wireguardEgress,omitzero"`
	WireGuardRequireApproval  bool                  `json:"wireguardRequireApproval,omitempty"`
}

// DefaultServerConfig 返回带默认值的服务端配置。
//
// Token 与 DashboardPwd 刻意留空：空值由 main 在启动时随机生成并落盘，
// 写死 admin/admin 会让公网部署开箱即被接管。
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		BindAddr:                "0.0.0.0",
		BindPort:                7000,
		DashboardAddr:           "127.0.0.1",
		VhostBindAddr:           "127.0.0.1",
		DashboardPort:           7500,
		DashboardUser:           "admin",
		DashboardPwd:            "",
		Token:                   "",
		ControlTLSCertPath:      "control-cert.pem",
		ControlTLSKeyPath:       "control-key.pem",
		SubDomainHost:           "",
		AllowPorts:              "10000-60000",
		MaxPortsPerClient:       0,
		LogLevel:                "info",
		VhostHTTPPort:           0,
		VhostHTTPSPort:          0,
		WireGuardStatePath:      "wireguard-state.json",
		WireGuardIPv4Pool:       "10.240.0.0/16",
		WireGuardIPv6Pool:       "fd00:240::/48",
		WireGuardInterface:      "",
		WireGuardPrivateKeyPath: "",
		WireGuardListenPort:     51820,
		WireGuardIPv4Address:    "10.240.0.1/16",
		WireGuardIPv6Address:    "fd00:240::1/48",
	}
}

// ============================================================
// 客户端配置
// ============================================================

// ProxyPolicy 默认不修改系统代理，直连例外需用户显式选择。
type ProxyPolicy struct {
	System    string `json:"system,omitempty"`
	BypassLAN bool   `json:"bypassLAN,omitempty"`
	Direct    string `json:"direct,omitempty"`
	CNIPv4    string `json:"cnIPv4,omitempty"`
	GlobalLAN bool   `json:"globalLAN,omitempty"`
}

// ClientConfig 客户端运行参数。
type ClientConfig struct {
	ServerAddr    string           `json:"serverAddr"`    // 服务端地址
	ServerPort    int              `json:"serverPort"`    // 服务端 bindPort
	Token         string           `json:"token"`         // 接入令牌
	DashboardPort int              `json:"dashboardPort"` // 本地 Web 面板端口，默认 7400
	DashboardUser string           `json:"dashboardUser"`
	DashboardPwd  string           `json:"dashboardPwd"`
	LogLevel      string           `json:"logLevel"`
	Proxies       []*msg.ProxyConf `json:"proxies"` // 端口映射列表

	// WireGuard 客户端配置。私钥只保存到 WireGuardPrivateKeyPath，不进入普通配置 JSON。
	WireGuardEnabled           bool        `json:"wireguardEnabled,omitempty"`
	WireGuardMode              string      `json:"wireguardMode,omitempty"`
	WireGuardProxySOCKS5Addr   string      `json:"wireguardProxySocks5Addr,omitempty"`
	WireGuardProxyHTTPAddr     string      `json:"wireguardProxyHttpAddr,omitempty"`
	WireGuardProxyPolicy       ProxyPolicy `json:"wireguardProxyPolicy,omitzero"`
	WireGuardDNSServers        []string    `json:"wireguardDnsServers,omitempty"`
	WireGuardKillSwitch        bool        `json:"wireguardKillSwitch,omitempty"`
	WireGuardIPv6Policy        string      `json:"wireguardIpv6Policy,omitempty"`
	WireGuardInterface         string      `json:"wireguardInterface,omitempty"`
	WireGuardPrivateKeyPath    string      `json:"wireguardPrivateKeyPath,omitempty"`
	WireGuardServerKey         string      `json:"wireguardServerKey,omitempty"`
	WireGuardEndpoint          string      `json:"wireguardEndpoint,omitempty"`
	WireGuardAllowedIPs        []string    `json:"wireguardAllowedIps,omitempty"`
	WireGuardAddress4          string      `json:"wireguardAddress4,omitempty"`
	WireGuardAddress6          string      `json:"wireguardAddress6,omitempty"`
	WireGuardListenPort        int         `json:"wireguardListenPort,omitempty"`
	WireGuardKeepaliveSeconds  int         `json:"wireguardKeepaliveSeconds,omitempty"`
	WireGuardEnrollmentToken   string      `json:"wireguardEnrollmentToken,omitempty"`
	WireGuardDeviceToken       string      `json:"wireguardDeviceToken,omitempty"`
	WireGuardServerFingerprint string      `json:"wireguardServerFingerprint,omitempty"`
	WireGuardOnly              bool        `json:"wireguardOnly,omitempty"`
	WireGuardApprovalPending   bool        `json:"wireguardApprovalPending,omitempty"`
	WireGuardUserID            string      `json:"wireguardUserId,omitempty"`
	WireGuardDeviceID          string      `json:"wireguardDeviceId,omitempty"`
	WireGuardAutoConnect       bool        `json:"wireguardAutoConnect,omitempty"`

	// Windows 全局模式在面板确认后才允许随客户端自动启用。
	WireGuardWindowsGlobalConfirmed bool `json:"wireguardWindowsGlobalConfirmed,omitempty"`
}

// DefaultClientConfig 返回带默认值的客户端配置。
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		ServerAddr:                "127.0.0.1",
		ServerPort:                7000,
		Token:                     "",
		DashboardPort:             7400,
		DashboardUser:             "admin",
		DashboardPwd:              "",
		LogLevel:                  "info",
		Proxies:                   []*msg.ProxyConf{},
		WireGuardMode:             "app-proxy",
		WireGuardProxySOCKS5Addr:  "127.0.0.1:10808",
		WireGuardProxyHTTPAddr:    "127.0.0.1:10809",
		WireGuardDNSServers:       []string{"1.1.1.1", "1.0.0.1"},
		WireGuardKillSwitch:       true,
		WireGuardIPv6Policy:       "blocked",
		WireGuardPrivateKeyPath:   "wireguard-client.key",
		WireGuardKeepaliveSeconds: 25,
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
//
// 解析失败时把坏文件改名留档并回落到默认值：直接报错退出的话，
// 在 Restart=always 下会变成每 3 秒一次的崩溃循环，只能人工登机修。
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
		bad := s.path + ".bad"
		if renameErr := os.Rename(s.path, bad); renameErr != nil {
			return fmt.Errorf("配置解析失败且无法留档: %w", err)
		}
		log.Warnf("配置 %s 解析失败（%v），已留档为 %s 并回落默认配置", s.path, err, bad)
		s.cfg = s.def()
		return nil
	}
	s.cfg = cfg
	return nil
}

// cloneConfig 为包含切片/指针的客户端配置创建隔离快照。
func cloneConfig[T any](cfg T) T {
	switch value := any(cfg).(type) {
	case ServerConfig:
		clone := value
		return any(clone).(T)
	case ClientConfig:
		clone := value
		clone.WireGuardDNSServers = append([]string(nil), value.WireGuardDNSServers...)
		clone.WireGuardAllowedIPs = append([]string(nil), value.WireGuardAllowedIPs...)
		clone.Proxies = make([]*msg.ProxyConf, len(value.Proxies))
		for i, proxy := range value.Proxies {
			if proxy == nil {
				continue
			}
			item := *proxy
			clone.Proxies[i] = &item
		}
		return any(clone).(T)
	default:
		return cfg
	}
}

// Get 返回与 Store 内部状态隔离的配置快照。
func (s *Store[T]) Get() T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

// Set 先原子落盘，再提交内存状态；写入失败时保持旧配置。
func (s *Store[T]) Set(cfg T) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneConfig(cfg)
	if err := saveToFile(s.path, next); err != nil {
		return err
	}
	s.cfg = next
	return nil
}

// Update 在同一把锁内完成读取、修改、持久化和内存提交，避免并发更新互相覆盖。
func (s *Store[T]) Update(fn func(*T)) error {
	return s.UpdateIf(func(next *T) error { fn(next); return nil })
}

// UpdateIf 在更新锁内核对原值，校验失败时不写文件。
func (s *Store[T]) UpdateIf(fn func(*T) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneConfig(s.cfg)
	if err := fn(&next); err != nil {
		return err
	}
	next = cloneConfig(next)
	if err := saveToFile(s.path, next); err != nil {
		return err
	}
	s.cfg = next
	return nil
}

// saveToFile 原子写入：先写临时文件再 rename，避免中途崩溃损坏配置。
//
// 临时名带随机后缀：面板保存与命令行落盘可能并发，共用固定的 path+".tmp"
// 会互相截断，rename 出去的可能是半截 JSON，下次启动直接解析失败。
func saveToFile(path string, v any) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	// 0600：配置里有明文 token 与面板口令，0644 对同机其他用户可读
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	// fsync 后再 rename：否则断电可能留下空文件，重启即崩溃循环
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	tmp = "" // 已改名，不要再删
	return nil
}

// SaveConfig 对外暴露的保存入口，用于面板保存配置。
func SaveConfig(path string, v any) error { return saveToFile(path, v) }
