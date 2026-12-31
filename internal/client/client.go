// Package client 实现内网穿透客户端：
// 连接服务端、登录鉴权、上报端口映射、按需建立工作连接，
// 并把服务端转发来的流量代理到内网目标服务，同时提供本地 Web 面板。
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/config"
	"tunnel/internal/diagnostics"
	"tunnel/internal/log"
	"tunnel/internal/msg"
	"tunnel/internal/systemproxy"
	"tunnel/internal/util"
	"tunnel/internal/wireguard"
)

// Version 客户端版本号。
const Version = "1.0.0"

// 连接状态。
const (
	StatusDisconnected = "disconnected"
	StatusConnecting   = "connecting"
	StatusOnline       = "online"
	StatusRetrying     = "retrying"
)

var ErrWireGuardServerNotReady = errors.New("wireguard server data plane is not ready")
var errWireGuardRateLimited = errors.New("wireguard authentication rate limited")
var ErrWireGuardApprovalPending = errors.New("设备等待管理员批准")
var errWireGuardEnrollmentNeedsInput = errors.New("WireGuard 注册需要处理")
var errWireGuardNeedsElevation = errors.New("请以管理员或 root 权限重新启动客户端")
var errWindowsGlobalConfirmation = errors.New("升级后首次使用 Windows 全局代理，请在面板重新点击连接并确认对整机网络的影响")

// Client 客户端实例。
type Client struct {
	store *config.Store[config.ClientConfig]

	// instanceID 进程级唯一标识，随登录包上报给服务端。
	// 服务端据此区分「同一客户端重连」与「同主机上的不同客户端进程」。
	instanceID string

	conn              net.Conn // 控制连接
	runID             string
	server            string // 服务端返回的标识
	mcpURL            string // 仅由当前已校验证书的控制连接下发
	mcpIdentity       string
	diagnosticConsent *config.Store[diagnosticConsent]
	diagnosticBlocked atomic.Bool
	writeMu           sync.Mutex
	diagnostics       diagnostics.Session
	diagnosticOpMu    sync.Mutex
	diagnosticBusy    atomic.Bool

	mu      sync.RWMutex
	status  string
	lastErr string
	retry   int

	// 代理状态汇总：proxyName -> *ProxyStatus
	proxyMu     sync.RWMutex
	proxies     map[string]*ProxyStatus
	proxyChange *mappingChange

	// 配置变更通知，触发重新上报隧道
	reloadCh chan struct{}

	// 工作连接处理。workerMu 串行化 WaitGroup.Add 与 Close/Wait。
	workerMu      sync.Mutex
	closing       bool
	sessionCtx    context.Context
	sessionCancel context.CancelFunc
	sessionWg     sync.WaitGroup
	workerWg      sync.WaitGroup

	closeCh   chan struct{}
	closeOnce sync.Once

	wireguardOpMu       sync.Mutex
	wireguardMu         sync.Mutex
	wireguardClient     *wireguard.Client
	wireguardBackend    wireguard.ClientBackend
	wireguardSession    *wireguard.ClientSession
	wireguardConnecting bool
	wireguardMode       string
	wireguardConfig     *wireguard.ClientConfig
	wireguardNetwork    wireGuardNetworkConfig
	wireguardPublicKey  string
	wireguardLastErr    string
	proxyConsent        *proxyConsent

	newWireGuardBackend              func(string) (wireguard.ClientBackend, error)
	newWireGuardAppProxyRouteBackend func(string) (wireguard.NetworkBackend, error)
	newWireGuardAppProxy             func(wireguard.AppProxyConfig) (wireguard.AppProxyRunner, error)
}

// ProxyStatus 单条隧道在客户端侧的运行状态。
type ProxyStatus struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	LocalAddr  string `json:"localAddr"`
	RemotePort int    `json:"remotePort"`
	RemoteAddr string `json:"remoteAddr"`
	Domain     string `json:"domain"`
	Enabled    bool   `json:"enabled"`
	Online     bool   `json:"online"`
	Error      string `json:"error"`
	Conns      uint64 `json:"conns"`
	TrafficIn  uint64 `json:"trafficIn"`
	TrafficOut uint64 `json:"trafficOut"`
	UpdatedAt  int64  `json:"updatedAt"`
}

// New 创建客户端实例。
func New(store *config.Store[config.ClientConfig]) *Client {
	cfg := store.Get()
	log.SetLevel(log.ParseLevel(cfg.LogLevel))
	consent, _ := config.NewStore(store.Path()+".mcp-readonly.json", func() diagnosticConsent { return diagnosticConsent{} })
	c := &Client{
		store:             store,
		diagnosticConsent: consent,
		instanceID:        util.RandomToken(8), // 每个进程唯一，重连期间保持不变
		status:            StatusDisconnected,
		proxies:           make(map[string]*ProxyStatus),
		reloadCh:          make(chan struct{}, 1),
		closeCh:           make(chan struct{}),
	}
	c.diagnostics.VPNStatus = c.diagnosticVPN
	return c
}

// InstanceID 返回本进程实例标识（面板与日志可用于定位具体客户端进程）。
func (c *Client) InstanceID() string { return c.instanceID }

// Config 返回当前客户端配置。
func (c *Client) Config() config.ClientConfig { return c.store.Get() }

// Status 返回当前连接状态。
func (c *Client) Status() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.status
}

// LastError 返回最近一次错误信息。
func (c *Client) LastError() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastErr
}

func newPlatformWireGuardBackend(name string) (wireguard.ClientBackend, error) {
	if runtime.GOOS == "windows" && !hasAdminPrivileges() {
		return nil, fmt.Errorf("创建 Windows VPN 网卡失败，%w", errWireGuardNeedsElevation)
	}
	return wireguard.NewClientBackend(name)
}

func closeWireGuardBackend(backend wireguard.ClientBackend) error {
	if closer, ok := backend.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

// WireGuardStatus 是客户端面板展示用的本地 WireGuard 状态。
type WireGuardStatus struct {
	Enabled        bool                  `json:"enabled"`
	AutoConnect    bool                  `json:"autoConnect"`
	State          wireguard.ClientState `json:"state"`
	Interface      string                `json:"interface"`
	Mode           string                `json:"mode"`
	ProxySOCKS5    string                `json:"proxySocks5"`
	ProxyHTTP      string                `json:"proxyHttp"`
	PublicKey      string                `json:"publicKey"`
	Endpoint       string                `json:"endpoint"`
	HasHandshake   bool                  `json:"hasHandshake"`
	LastHandshake  time.Time             `json:"lastHandshake,omitempty"`
	ReceiveBytes   uint64                `json:"receiveBytes"`
	TransmitBytes  uint64                `json:"transmitBytes"`
	LastError      string                `json:"lastError"`
	CleanupPending bool                  `json:"cleanupPending"`
	Userspace      bool                  `json:"userspace"`
	SystemProxy    string                `json:"systemProxy,omitempty"`
	BypassLAN      bool                  `json:"bypassLAN,omitempty"`
}

type wireGuardNetworkConfig struct {
	policy               config.ProxyPolicy
	socks, http, control string
	ipv6                 wireguard.IPv6Policy
	dns                  []string
}

func (n wireGuardNetworkConfig) equal(other wireGuardNetworkConfig) bool {
	return n.socks == other.socks && n.http == other.http && n.control == other.control &&
		n.ipv6 == other.ipv6 && n.policy == other.policy && slices.Equal(n.dns, other.dns)
}

func wireGuardProxyAddresses(cfg config.ClientConfig) (string, string) {
	socks := strings.TrimSpace(cfg.WireGuardProxySOCKS5Addr)
	http := strings.TrimSpace(cfg.WireGuardProxyHTTPAddr)
	defaults := config.DefaultClientConfig()
	if socks == "" {
		socks = defaults.WireGuardProxySOCKS5Addr
	}
	if http == "" {
		http = defaults.WireGuardProxyHTTPAddr
	}
	return socks, http
}

// 保留历史时间用于排查，超过 WireGuard 的 180 秒会话有效期则等待新握手。
func hasRecentHandshake(last time.Time) bool {
	age := time.Since(last)
	return !last.IsZero() && age >= 0 && age < 3*time.Minute
}

// WireGuardStatus 优先报告正在运行的会话，不把尚未生效的设置显示为已连接。
func (c *Client) WireGuardStatus() WireGuardStatus {
	cfg := c.Config()
	c.wireguardMu.Lock()
	wgClient := c.wireguardClient
	backend := c.wireguardBackend
	session := c.wireguardSession
	state := wireguard.ClientDisconnected
	if wgClient != nil {
		state = wgClient.State()
	} else if c.wireguardConnecting {
		state = wireguard.ClientConnecting
	} else if c.wireguardLastErr != "" {
		state = wireguard.ClientError
	}
	mode := strings.TrimSpace(cfg.WireGuardMode)
	if mode == "" {
		mode = "app-proxy"
	}
	proxySOCKS5, proxyHTTP := wireGuardProxyAddresses(cfg)
	status := WireGuardStatus{
		Enabled:     cfg.WireGuardEnabled,
		AutoConnect: cfg.WireGuardAutoConnect,
		State:       state,
		Interface:   cfg.WireGuardInterface,
		Mode:        mode,
		ProxySOCKS5: proxySOCKS5,
		ProxyHTTP:   proxyHTTP,
		PublicKey:   c.wireguardPublicKey,
		Endpoint:    cfg.WireGuardEndpoint,
		LastError:   c.wireguardLastErr,
	}
	if active := c.wireguardConfig; active != nil {
		status.Mode = c.wireguardMode
		status.Endpoint = active.Endpoint
		status.Interface = active.InterfaceName
		status.ProxySOCKS5 = c.wireguardNetwork.socks
		status.ProxyHTTP = c.wireguardNetwork.http
		status.BypassLAN = c.wireguardNetwork.policy.GlobalLAN
		if status.Mode == "app-proxy" {
			status.BypassLAN = c.wireguardNetwork.policy.BypassLAN
			status.SystemProxy = c.wireguardNetwork.policy.System
			_, status.Userspace = backend.(tunnelDialer)
			if status.Userspace {
				status.Interface = ""
			}
		}
	}
	if cfg.WireGuardApprovalPending {
		status.State = wireguard.ClientPendingApproval
		if status.LastError == "" {
			status.LastError = ErrWireGuardApprovalPending.Error()
		}
	}
	if named, ok := backend.(interface{ InterfaceName() string }); ok && !status.Userspace {
		if actual := strings.TrimSpace(named.InterfaceName()); actual != "" {
			status.Interface = actual
		}
	}
	c.wireguardMu.Unlock()

	if session != nil {
		if err := session.RestoreError(); err != nil {
			status.State = wireguard.ClientError
			status.CleanupPending = true
			if status.LastError == "" {
				status.LastError = err.Error()
			} else if !strings.Contains(status.LastError, err.Error()) {
				status.LastError += "。恢复网络失败，" + err.Error()
			}
			return status
		}
	}
	if statsBackend, ok := backend.(wireguard.StatsBackend); ok {
		stats, err := statsBackend.PeerStats()
		if err != nil {
			if status.State == wireguard.ClientConnected {
				status.State = wireguard.ClientError
				if status.LastError == "" {
					status.LastError = err.Error()
				}
			}
			return status
		}
		for _, peer := range stats {
			status.ReceiveBytes += peer.ReceiveBytes
			status.TransmitBytes += peer.TransmitBytes
			if peer.LastHandshake.After(status.LastHandshake) {
				status.LastHandshake = peer.LastHandshake
			}
		}
		status.HasHandshake = hasRecentHandshake(status.LastHandshake)
		if status.State == wireguard.ClientConnected && !status.HasHandshake {
			status.State = wireguard.ClientConnecting
			if !status.LastHandshake.IsZero() {
				status.State = wireguard.ClientReconnecting
				if status.LastError == "" {
					status.LastError = "VPN 最近一次握手已过期，正在等待新握手。请检查网络和服务器 UDP 端口。"
				}
			}
		}
	}
	return status
}

// ConnectWireGuard 从客户端配置建立原生 WireGuard 会话。
// 私钥自动生成并写入独立的 0600 key store，普通配置和日志不保存私钥。
func (c *Client) ConnectWireGuard(ctx context.Context) error {
	c.wireguardOpMu.Lock()
	defer c.wireguardOpMu.Unlock()
	return c.connectWireGuardLocked(ctx, c.Config())
}

// 自动连接独立于控制连接重试，避免握手超时导致服务分享掉线。
func (c *Client) autoConnectWireGuard(ctx context.Context, authorized config.ClientConfig) {
	for attempt := 1; ; attempt++ {
		c.wireguardOpMu.Lock()
		cfg := c.Config()
		// 在操作锁内重新确认，避免用户已主动断开时旧重试任务重新建立 VPN。
		if ctx.Err() != nil || !cfg.WireGuardAutoConnect || !cfg.WireGuardEnabled ||
			cfg.WireGuardApprovalPending || !sameControlDial(authorized, cfg) {
			c.wireguardOpMu.Unlock()
			return
		}
		err := c.connectWireGuardLocked(ctx, cfg)
		pendingRestore := err != nil && c.hasPendingWireGuardRestore()
		c.wireguardOpMu.Unlock()
		if err == nil || ctx.Err() != nil || errors.Is(err, errWireGuardNeedsElevation) ||
			errors.Is(err, errWindowsGlobalConfirmation) || errors.Is(err, systemproxy.ErrConflict) ||
			errors.Is(err, systemproxy.ErrUnsupported) || errors.Is(err, errProxySettings) || pendingRestore {
			return
		}
		delay := reconnectDelay(attempt, err)
		log.Warnf("自动连接 WireGuard 失败，将在 %s 后重试: %v", util.FormatDuration(delay), err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (c *Client) connectWireGuardLocked(ctx context.Context, cfg config.ClientConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// 旧策略可能影响 DNS 和控制连接，必须先恢复，再解析新端点。
	if c.hasPendingWireGuardRestore() {
		if err := c.disconnectWireGuardLocked(context.WithoutCancel(ctx)); err != nil {
			return err
		}
	}
	c.wireguardMu.Lock()
	c.wireguardConnecting = true
	c.wireguardLastErr = ""
	c.wireguardMu.Unlock()
	defer func() {
		c.wireguardMu.Lock()
		c.wireguardConnecting = false
		c.wireguardMu.Unlock()
	}()
	if cfg.WireGuardApprovalPending {
		c.setWireGuardError(ErrWireGuardApprovalPending)
		return ErrWireGuardApprovalPending
	}
	if !cfg.WireGuardEnabled {
		err := errors.New("WireGuard 客户端未启用")
		c.setWireGuardError(err)
		return err
	}
	if strings.TrimSpace(cfg.WireGuardServerKey) == "" || strings.TrimSpace(cfg.WireGuardEndpoint) == "" {
		err := errors.New("WireGuard 服务端公钥和 endpoint 不能为空")
		c.setWireGuardError(err)
		return err
	}
	mode := strings.TrimSpace(cfg.WireGuardMode)
	if mode == "" {
		mode = "app-proxy"
	}
	if mode != "app-proxy" && mode != "global" {
		err := fmt.Errorf("不支持的 WireGuard 代理模式 %q", mode)
		c.setWireGuardError(err)
		return err
	}
	if mode == "global" && !wireguard.SupportsGlobalMode() {
		err := fmt.Errorf("当前平台 %s 尚未实现全局代理；请先使用应用代理模式", runtime.GOOS)
		c.setWireGuardError(err)
		return err
	}
	// 旧版 Windows 允许保存 global。自动连接和面板直接连接都需要先确认。
	if runtime.GOOS == "windows" && mode == "global" && !cfg.WireGuardWindowsGlobalConfirmed {
		c.setWireGuardError(errWindowsGlobalConfirmation)
		return errWindowsGlobalConfirmation
	}
	if mode == "global" && !hasAdminPrivileges() {
		err := fmt.Errorf("全局代理需要配置系统 DNS、默认路由和 Kill Switch，%w", errWireGuardNeedsElevation)
		c.setWireGuardError(err)
		return err
	}

	interfaceName := strings.TrimSpace(cfg.WireGuardInterface)
	if interfaceName == "" && runtime.GOOS == "linux" {
		interfaceName = "wg-tunnel"
	}
	privateKey, key, err := c.loadOrCreateWireGuardKey()
	if err != nil {
		c.setWireGuardError(err)
		return err
	}
	allowedIPs := append([]string(nil), cfg.WireGuardAllowedIPs...)
	hasIPv4Default := false
	for _, allowedIP := range allowedIPs {
		if strings.TrimSpace(allowedIP) == "0.0.0.0/0" {
			hasIPv4Default = true
			break
		}
	}
	if !hasIPv4Default {
		allowedIPs = append(allowedIPs, "0.0.0.0/0")
	}
	wgConfig := wireguard.ClientConfig{
		InterfaceName: interfaceName,
		PrivateKey:    privateKey,
		ServerKey:     cfg.WireGuardServerKey,
		Endpoint:      cfg.WireGuardEndpoint,
		AllowedIPs:    allowedIPs,
		Address4:      cfg.WireGuardAddress4,
		Address6:      cfg.WireGuardAddress6,
		ListenPort:    cfg.WireGuardListenPort,
		Keepalive:     time.Duration(cfg.WireGuardKeepaliveSeconds) * time.Second,
	}
	settings := wireGuardNetworkConfig{dns: slices.Clone(cfg.WireGuardDNSServers), policy: cfg.WireGuardProxyPolicy}
	var direct *wireguard.DirectRules
	if len(settings.dns) == 0 {
		settings.dns = config.DefaultClientConfig().WireGuardDNSServers
	}
	if mode == "global" {
		wgConfig.Endpoint, err = wireguard.ResolveNativeEndpoint(ctx, cfg.WireGuardEndpoint)
		if err != nil {
			c.setWireGuardError(err)
			return err
		}
		settings.ipv6 = wireguard.IPv6Policy(cfg.WireGuardIPv6Policy)
		if runtime.GOOS == "windows" {
			settings.control, err = c.controlEndpoint(cfg)
			if err != nil {
				c.setWireGuardError(err)
				return err
			}
		} else if settings.policy.GlobalLAN {
			if address, e := c.controlEndpoint(cfg); e == nil {
				if ip, _, e := net.SplitHostPort(address); e == nil && net.ParseIP(ip).To4() != nil {
					settings.control = address
				}
			}
		}
	} else {
		settings.socks, settings.http = wireGuardProxyAddresses(cfg)
		direct, err = validateProxySettings(cfg)
		if err != nil {
			c.setWireGuardError(err)
			return err
		}
	}

	c.wireguardMu.Lock()
	currentClient := c.wireguardClient
	currentConfig := c.wireguardConfig
	currentMode := c.wireguardMode
	if currentClient != nil && currentConfig != nil &&
		currentClient.State() == wireguard.ClientConnected &&
		currentMode == mode && c.wireguardNetwork.equal(settings) && sameWireGuardClientConfig(*currentConfig, wgConfig) {
		c.wireguardLastErr = ""
		c.wireguardMu.Unlock()
		return nil
	}
	c.wireguardMu.Unlock()

	// 控制连接断开或页面关闭时也必须完整恢复旧网卡、DNS 和路由。
	if err := c.disconnectWireGuardLocked(context.WithoutCancel(ctx)); err != nil {
		return fmt.Errorf("关闭旧 WireGuard 会话失败: %w", err)
	}

	var backend wireguard.ClientBackend
	switch {
	case c.newWireGuardBackend != nil:
		backend, err = c.newWireGuardBackend(interfaceName)
	case mode == "app-proxy":
		backend = wireguard.NewUserspaceClientBackend()
	default:
		backend, err = newPlatformWireGuardBackend(interfaceName)
	}
	if err != nil {
		c.setWireGuardError(err)
		return err
	}
	wgClient, err := wireguard.NewClient(backend)
	if err != nil {
		_ = closeWireGuardBackend(backend)
		c.setWireGuardError(err)
		return err
	}
	if err := wgClient.Connect(ctx, wgConfig); err != nil {
		_ = wgClient.Close(context.Background())
		_ = closeWireGuardBackend(backend)
		c.setWireGuardError(err)
		return err
	}
	if err := waitForWireGuardHandshake(ctx, backend, wgConfig.AllowedIPs); err != nil {
		_ = wgClient.Close(context.Background())
		_ = closeWireGuardBackend(backend)
		c.setWireGuardError(err)
		return err
	}

	actualInterfaceName := interfaceName
	if named, ok := backend.(interface{ InterfaceName() string }); ok {
		if actual := strings.TrimSpace(named.InterfaceName()); actual != "" {
			actualInterfaceName = actual
		}
	}
	var (
		network *wireguard.GlobalManager
		plan    *wireguard.GlobalPlan
		proxy   wireguard.AppProxyRunner
	)
	switch mode {
	case "app-proxy":
		// 用户态网络栈没有系统网卡，无需安装系统代理路由。
		if routeFactory := c.newWireGuardAppProxyRouteBackend; routeFactory != nil {
			routeBackend, routeErr := routeFactory(actualInterfaceName)
			if routeErr != nil {
				err = routeErr
				break
			}
			network, err = wireguard.NewGlobalManager(routeBackend)
			plan = &wireguard.GlobalPlan{InterfaceName: actualInterfaceName}
		}
		if err == nil {
			proxyConfig := wireguard.AppProxyConfig{
				InterfaceName:   actualInterfaceName,
				SOCKS5Addr:      settings.socks,
				HTTPConnectAddr: settings.http,
				DNSServers:      settings.dns,
				Direct:          direct,
			}
			if userspace, ok := backend.(tunnelDialer); ok {
				proxyConfig.TunnelDial = userspace.DialContext
			}
			proxyFactory := c.newWireGuardAppProxy
			if proxyFactory == nil {
				proxyFactory = func(cfg wireguard.AppProxyConfig) (wireguard.AppProxyRunner, error) {
					p, err := wireguard.NewAppProxy(cfg)
					if err != nil || settings.policy.System == "" {
						return p, err
					}
					return c.managedProxy(p, settings, direct), nil
				}
			}
			proxy, err = proxyFactory(proxyConfig)
		}
	case "global":
		resolverOrControl := "/etc/resolv.conf"
		if runtime.GOOS == "windows" {
			resolverOrControl = settings.control
		}
		globalBackend, backendErr := wireguard.NewGlobalNetworkBackend(actualInterfaceName, wgConfig.Endpoint, resolverOrControl)
		if backendErr != nil {
			err = backendErr
			break
		}
		network, err = wireguard.NewGlobalManager(globalBackend)
		if err == nil {
			var globalPlan wireguard.GlobalPlan
			globalPlan, err = wireguard.BuildGlobalPlan(wireguard.GlobalPolicy{
				BypassLAN:     settings.policy.GlobalLAN,
				Control:       settings.control,
				TunnelIPs:     append(slices.Clone(wgConfig.AllowedIPs), wgConfig.Address4),
				InterfaceName: actualInterfaceName,
				Endpoint:      wgConfig.Endpoint,
				IPv4Tunnel:    true,
				IPv6:          settings.ipv6,
				DNSServers:    settings.dns,
				KillSwitch:    true,
			})
			if err == nil {
				plan = &globalPlan
			}
		}
	}
	if err != nil {
		_ = wgClient.Close(context.Background())
		_ = closeWireGuardBackend(backend)
		c.setWireGuardError(err)
		return err
	}

	session, err := wireguard.NewClientSession(wgClient, network, proxy)
	if err == nil {
		err = session.Connect(ctx, wgConfig, plan)
	}
	if err != nil {
		if session != nil && session.RestoreError() != nil {
			return c.retainWireGuardCleanup(session, backend, err)
		}
		if session != nil {
			err = errors.Join(err, session.Close(context.Background()))
		} else {
			err = errors.Join(err, wgClient.Close(context.Background()))
		}
		err = errors.Join(err, closeWireGuardBackend(backend))
		c.setWireGuardError(err)
		return err
	}

	configCopy := wgConfig
	c.wireguardMu.Lock()
	c.wireguardClient = wgClient
	c.wireguardBackend = backend
	c.wireguardSession = session
	c.wireguardMode = mode
	c.wireguardConfig = &configCopy
	c.wireguardNetwork = settings
	c.wireguardPublicKey = key.PublicKey().String()
	c.wireguardLastErr = ""
	c.wireguardMu.Unlock()
	return nil
}

// Windows 控制连接的例外路由应匹配本次实际拨通的 IP，不能依赖第二次 DNS 解析。
func (c *Client) controlEndpoint(cfg config.ClientConfig) (string, error) {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn != nil {
		if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && addr.IP != nil && addr.Port > 0 {
			if addr.IP.To4() == nil {
				return "", errors.New("当前控制连接使用 IPv6，请在面板选择全局代理并重新连接到支持 IPv4 的服务器")
			}
			return addr.String(), nil
		}
	}
	return net.JoinHostPort(cfg.ServerAddr, strconv.Itoa(cfg.ServerPort)), nil
}

func waitForWireGuardHandshake(ctx context.Context, backend wireguard.ClientBackend, allowedIPs []string) error {
	statsBackend, ok := backend.(wireguard.StatsBackend)
	if !ok {
		return nil
	}
	if len(allowedIPs) == 0 {
		return errors.New("WireGuard 未配置可用于首次握手的目标地址")
	}
	probeIP, _, err := net.ParseCIDR(strings.TrimSpace(allowedIPs[0]))
	if err != nil {
		return fmt.Errorf("解析 WireGuard 握手探测地址失败: %w", err)
	}
	probeAddr := net.JoinHostPort(probeIP.String(), "9")

	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var lastProbeErr error
	probeDial := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	if userspace, ok := backend.(tunnelDialer); ok {
		probeDial = userspace.DialContext
	}
	for {
		stats, err := statsBackend.PeerStats()
		if err != nil {
			return fmt.Errorf("读取 WireGuard 握手状态失败: %w", err)
		}
		for _, peer := range stats {
			if hasRecentHandshake(peer.LastHandshake) {
				return nil
			}
		}
		// 接口地址刚添加时处于 Tentative（Windows DAD 未完成），此时 UDP connect
		// 会报 host unreachable；持续重试直到地址可用或超时。
		if probeConn, dialErr := probeDial(
			waitCtx, "udp", probeAddr,
		); dialErr != nil {
			lastProbeErr = dialErr
		} else {
			_, lastProbeErr = probeConn.Write([]byte{0})
			_ = probeConn.Close()
		}
		select {
		case <-waitCtx.Done():
			if lastProbeErr != nil {
				return fmt.Errorf("等待 WireGuard 首次握手超时（探测地址暂不可达: %v）；请检查服务端 UDP 端口、防火墙和 endpoint", lastProbeErr)
			}
			return fmt.Errorf("等待 WireGuard 首次握手超时；请检查服务端 UDP 端口、防火墙和 endpoint")
		case <-ticker.C:
		}
	}
}

func sameWireGuardClientConfig(a, b wireguard.ClientConfig) bool {
	if a.InterfaceName != b.InterfaceName ||
		a.PrivateKey != b.PrivateKey ||
		a.ServerKey != b.ServerKey ||
		a.Endpoint != b.Endpoint ||
		a.Address4 != b.Address4 ||
		a.Address6 != b.Address6 ||
		a.ListenPort != b.ListenPort ||
		a.Keepalive != b.Keepalive ||
		len(a.AllowedIPs) != len(b.AllowedIPs) {
		return false
	}
	for i := range a.AllowedIPs {
		if a.AllowedIPs[i] != b.AllowedIPs[i] {
			return false
		}
	}
	return true
}

func (c *Client) setWireGuardError(err error) {
	if err == nil {
		return
	}
	c.wireguardMu.Lock()
	c.wireguardLastErr = err.Error()
	c.wireguardMu.Unlock()
}

func (c *Client) loadOrCreateWireGuardKey() (string, wgtypes.Key, error) {
	cfg := c.Config()
	keyPath := strings.TrimSpace(cfg.WireGuardPrivateKeyPath)
	if keyPath == "" {
		keyPath = "wireguard-client.key"
	}
	if !filepath.IsAbs(keyPath) {
		keyPath = filepath.Join(ConfigDir(), keyPath)
	}
	store, err := wireguard.NewFileKeyStore(keyPath)
	if err != nil {
		return "", wgtypes.Key{}, err
	}
	privateKey, err := store.Load()
	if errors.Is(err, os.ErrNotExist) {
		key, genErr := wgtypes.GeneratePrivateKey()
		if genErr != nil {
			return "", wgtypes.Key{}, genErr
		}
		privateKey = key.String()
		if err := store.Save(privateKey); err != nil {
			return "", wgtypes.Key{}, err
		}
	} else if err != nil {
		return "", wgtypes.Key{}, fmt.Errorf("读取 WireGuard 私钥失败: %w", err)
	}
	key, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return "", wgtypes.Key{}, fmt.Errorf("解析 WireGuard 私钥失败: %w", err)
	}
	return privateKey, key, nil
}

// GenerateWireGuardKey 在独立 0600 key store 中生成新私钥，并返回对应公钥。
// 连接中的会话不能轮换，避免新旧公钥与服务端登记不一致。
func (c *Client) GenerateWireGuardKey() (string, error) {
	c.wireguardMu.Lock()
	if c.wireguardClient != nil && c.wireguardClient.State() == wireguard.ClientConnected {
		c.wireguardMu.Unlock()
		return "", errors.New("请先断开当前 WireGuard 会话")
	}
	c.wireguardMu.Unlock()

	cfg := c.Config()
	keyPath := strings.TrimSpace(cfg.WireGuardPrivateKeyPath)
	if keyPath == "" {
		keyPath = "wireguard-client.key"
	}
	if !filepath.IsAbs(keyPath) {
		keyPath = filepath.Join(ConfigDir(), keyPath)
	}
	store, err := wireguard.NewFileKeyStore(keyPath)
	if err != nil {
		return "", err
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", err
	}
	if err := store.Save(key.String()); err != nil {
		return "", fmt.Errorf("保存 WireGuard 私钥失败: %w", err)
	}
	publicKey := key.PublicKey().String()
	c.wireguardMu.Lock()
	c.wireguardPublicKey = publicKey
	c.wireguardLastErr = ""
	c.wireguardMu.Unlock()
	return publicKey, nil
}

// DisconnectWireGuard 清理本地 WireGuard 接口、地址和路由。
func (c *Client) DisconnectWireGuard(ctx context.Context) error {
	c.wireguardOpMu.Lock()
	defer c.wireguardOpMu.Unlock()
	return c.disconnectWireGuardLocked(context.WithoutCancel(ctx))
}

func (c *Client) hasPendingWireGuardRestore() bool {
	c.wireguardMu.Lock()
	session := c.wireguardSession
	c.wireguardMu.Unlock()
	return session != nil && session.RestoreError() != nil
}

// 只保留恢复原网络所需的句柄，不将待清理网卡标记为活动会话。
func (c *Client) retainWireGuardCleanup(session *wireguard.ClientSession, backend wireguard.ClientBackend, err error) error {
	err = fmt.Errorf("VPN 网络设置尚未恢复，请再次断开以重试: %w", err)
	c.wireguardMu.Lock()
	c.wireguardSession = session
	c.wireguardBackend = backend
	c.wireguardLastErr = err.Error()
	c.wireguardMu.Unlock()
	return err
}

func (c *Client) disconnectWireGuardLocked(ctx context.Context) error {
	c.wireguardMu.Lock()
	wgClient := c.wireguardClient
	backend := c.wireguardBackend
	session := c.wireguardSession
	c.wireguardClient = nil
	c.wireguardBackend = nil
	c.wireguardSession = nil
	c.wireguardMode = ""
	c.wireguardConfig = nil
	c.wireguardNetwork = wireGuardNetworkConfig{}
	c.wireguardLastErr = ""
	c.wireguardMu.Unlock()

	var err error
	if session != nil {
		err = session.Close(ctx)
		if session.RestoreError() != nil {
			return c.retainWireGuardCleanup(session, backend, err)
		}
	} else if wgClient != nil {
		err = wgClient.Close(ctx)
	}
	err = errors.Join(err, closeWireGuardBackend(backend))
	c.setWireGuardError(err)
	return err
}

// RunID 当前会话 ID。
func (c *Client) RunID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.runID
}

func (c *Client) setStatus(s string, err string) {
	c.mu.Lock()
	c.status = s
	if err != "" || s != StatusRetrying {
		c.lastErr = err
	}
	c.mu.Unlock()
}

// NotifyReload 通知客户端配置已变更，需要重新连接并上报隧道。
func (c *Client) NotifyReload() {
	select {
	case c.reloadCh <- struct{}{}:
	default:
	}
	// readLoop 阻塞在控制连接读取上；仅投递 channel 不会触发重连。
	// 关闭当前连接让 readLoop 退出，Run 主循环会消费 reloadCh 并立即重连。
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn != nil {
		_ = conn.Close()
	}
}

// RunDesktop 让未配置的新桌面客户端等用户选好用途，避免不停重试默认回环地址。
// 已配置的客户端和无头服务仍按原来的方式自动连接。
func (c *Client) RunDesktop() {
	c.run(true)
}

func needsSetup(cfg config.ClientConfig) bool {
	return cfg.ServerAddr == "127.0.0.1" && cfg.ServerPort == 7000 &&
		cfg.Token == "" && len(cfg.Proxies) == 0 && !cfg.WireGuardEnabled &&
		cfg.WireGuardEnrollmentToken == "" && cfg.WireGuardDeviceToken == "" &&
		cfg.WireGuardServerFingerprint == ""
}

// Run 主循环：连接 → 登录 → 上报隧道 → 维持心跳，断线自动重连。
func (c *Client) Run() {
	c.run(false)
}

func (c *Client) run(desktop bool) {
	if err := c.recoverSystemProxy(); err != nil {
		log.Warnf("恢复上次系统代理失败: %v", err)
		c.setWireGuardError(err)
	}
	for {
		select {
		case <-c.closeCh:
			return
		default:
		}
		if desktop && needsSetup(c.Config()) {
			c.setStatus(StatusDisconnected, "")
			select {
			case <-c.closeCh:
				return
			case <-c.reloadCh:
				continue
			}
		}

		err := c.connectAndRun()
		if errors.Is(err, errWireGuardEnrollmentNeedsInput) {
			c.setStatus(StatusDisconnected, err.Error())
			log.Warnf("WireGuard 注册已暂停: %v", err)
			select {
			case <-c.reloadCh:
				continue
			case <-c.closeCh:
				return
			}
		}
		if err != nil {
			c.setStatus(StatusRetrying, err.Error())
			log.Warnf("与服务端连接中断: %v", err)
		}

		select {
		case <-c.closeCh:
			return
		default:
		}

		// 指数退避重连：2s,4s,8s,... 上限 30s，并带抖动
		c.mu.Lock()
		c.retry++
		n := c.retry
		c.mu.Unlock()

		delay := reconnectDelay(n, err)

		log.Infof("将在 %s 后重连服务端…", util.FormatDuration(delay))
		c.setStatus(StatusRetrying, "")

		select {
		case <-time.After(delay):
		case <-c.reloadCh:
			// 配置变更，立即重连
			log.Infof("检测到配置变更，立即重连")
		case <-c.closeCh:
			return
		}
	}
}

// 兼容只返回错误文本的服务端，暂时性错误和设备重连仍保留退避。
func wireGuardEnrollmentRejection(hasInvitation bool, reply string) error {
	if !hasInvitation {
		return nil
	}
	detail := strings.TrimSpace(reply)
	switch {
	case detail == wireguard.ErrDuplicate.Error():
		return fmt.Errorf("%w：设备 ID 或公钥已登记。请恢复原设备配置，或请管理员协助使用新设备和新密钥注册", errWireGuardEnrollmentNeedsInput)
	case detail == wireguard.ErrInvalidEnrollmentToken.Error(),
		strings.HasPrefix(detail, wireguard.ErrInvalidEnrollmentToken.Error()+":"):
		return fmt.Errorf("%w：邀请码无效、已过期或已使用。请向管理员获取新邀请码后重新连接", errWireGuardEnrollmentNeedsInput)
	default:
		return nil
	}
}

func reconnectDelay(retry int, err error) time.Duration {
	if errors.Is(err, ErrWireGuardApprovalPending) {
		return 30 * time.Second
	}
	if errors.Is(err, ErrWireGuardServerNotReady) || errors.Is(err, errWireGuardRateLimited) {
		// Give the server time to recover before attempting authentication again.
		return 30 * time.Second
	}
	delay := time.Duration(1<<minInt(retry, 5)) * time.Second
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	return delay + time.Duration(rand.Int63n(int64(time.Second)))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// connectAndRun 建立一次完整会话，返回时代表连接已断开。
func (c *Client) connectAndRun() error {
	cfg := c.store.Get()
	addr := net.JoinHostPort(cfg.ServerAddr, strconv.Itoa(cfg.ServerPort))

	c.setStatus(StatusConnecting, "")
	log.Infof("正在连接服务端 %s …", addr)

	dialCtx, cancelDial := context.WithCancel(context.Background())
	dialDone := make(chan struct{})
	go func() {
		select {
		case <-c.closeCh:
			cancelDial()
		case <-dialDone:
		}
	}()
	conn, err := dialControl(dialCtx, cfg)
	close(dialDone)
	cancelDial()
	if err != nil {
		if errors.Is(err, ErrControlTLSIdentityMismatch) && cfg.WireGuardDeviceToken != "" {
			if disconnectErr := c.DisconnectWireGuard(context.Background()); disconnectErr != nil {
				log.Warnf("服务端 TLS 身份变化后清理本地 WireGuard 数据面失败: %v", disconnectErr)
			}
			c.setWireGuardError(err)
		}
		return fmt.Errorf("连接 %s 失败: %w", addr, err)
	}
	if !c.beginSession(conn) {
		_ = conn.Close()
		return errors.New("client closed")
	}
	defer c.endSession()
	defer conn.Close()

	// 登录沿用拨号时验证过的配置，防止首次设置期间把新凭据发给旧连接。
	if err := c.login(conn, cfg); err != nil {
		return err
	}

	c.setStatus(StatusOnline, "")
	c.resumeDiagnostics()
	log.Infof("已连接服务端，runID=%s", c.runID)
	authorized := c.Config()
	pendingApproval := authorized.WireGuardApprovalPending
	if pendingApproval {
		c.setWireGuardError(ErrWireGuardApprovalPending)
		if c.Config().WireGuardOnly {
			return ErrWireGuardApprovalPending
		}
	}
	if authorized.WireGuardAutoConnect && !pendingApproval {
		if ctx, ok := c.startWorker(); ok {
			go func() {
				defer c.workerWg.Done()
				c.autoConnectWireGuard(ctx, authorized)
			}()
		}
	}

	// 上报当前配置中的全部隧道
	if err := c.reportProxies(); err != nil {
		log.Warnf("上报隧道失败: %v", err)
	}

	return c.readLoop(conn)
}

// 拨号期间用户可能切换模式。在发送登录包之前重新检查地址族；
// 已发出的注册请求仍按设备身份接收凭证，避免丢失已消费的邀请。
func sameControlDial(a, b config.ClientConfig) bool {
	return controlDialNetwork(a) == controlDialNetwork(b) && sameControlIdentity(a, b)
}

func sameControlIdentity(a, b config.ClientConfig) bool {
	return a.ServerAddr == b.ServerAddr && a.ServerPort == b.ServerPort && a.Token == b.Token &&
		a.WireGuardServerFingerprint == b.WireGuardServerFingerprint &&
		a.WireGuardEnrollmentToken == b.WireGuardEnrollmentToken && a.WireGuardDeviceToken == b.WireGuardDeviceToken &&
		a.WireGuardUserID == b.WireGuardUserID && a.WireGuardDeviceID == b.WireGuardDeviceID &&
		a.WireGuardPrivateKeyPath == b.WireGuardPrivateKeyPath
}

// login 发送登录包并校验响应。
func (c *Client) login(conn net.Conn, cfg config.ClientConfig) error {
	if !sameControlDial(cfg, c.Config()) {
		return errors.New("连接设置已更新，重新拨号")
	}
	host := hostname()
	enrollmentToken := strings.TrimSpace(cfg.WireGuardEnrollmentToken)
	serverFingerprint := strings.ToLower(strings.TrimSpace(cfg.WireGuardServerFingerprint))
	if enrollmentToken != "" {
		parsedToken, invitationFingerprint, parseErr := wireguard.ParseEnrollmentCode(enrollmentToken)
		if parseErr != nil {
			return fmt.Errorf("解析 WireGuard 邀请码失败: %w", parseErr)
		}
		enrollmentToken = parsedToken
		if invitationFingerprint != "" {
			serverFingerprint = invitationFingerprint
		}
	}
	var wireGuardPublicKey string
	var err error
	if strings.TrimSpace(cfg.WireGuardEnrollmentToken) != "" || strings.TrimSpace(cfg.WireGuardDeviceToken) != "" {
		_, key, keyErr := c.loadOrCreateWireGuardKey()
		if keyErr != nil {
			return fmt.Errorf("准备 WireGuard 自动注册密钥失败: %w", keyErr)
		}
		wireGuardPublicKey = key.PublicKey().String()
	}

	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	err = msg.WriteMsg(conn, &msg.Message{
		Type:                     msg.TypeLogin,
		Token:                    cfg.Token,
		Hostname:                 host,
		OS:                       runtime.GOOS,
		Arch:                     runtime.GOARCH,
		Version:                  Version,
		Timestamp:                time.Now().Unix(),
		InstanceID:               c.instanceID,
		WireGuardEnrollmentToken: enrollmentToken,
		WireGuardDeviceToken:     cfg.WireGuardDeviceToken,
		WireGuardUserID:          cfg.WireGuardUserID,
		WireGuardDeviceID:        cfg.WireGuardDeviceID,
		WireGuardPublicKey:       wireGuardPublicKey,
	})
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("发送登录包失败: %w", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	resp, err := msg.ReadMsg(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("读取登录响应失败: %w", err)
	}
	if resp.Type != msg.TypeLoginResp {
		return fmt.Errorf("意外的响应类型 %q", resp.Type)
	}
	if !sameControlIdentity(cfg, c.Config()) {
		return errors.New("连接设置已更新，忽略旧服务器的登录响应")
	}
	if resp.Error != "" {
		// 服务端尚未校验设备凭据。保留现有会话，避免重试期间撤销全局断线保护。
		var temporary error
		switch {
		case resp.ErrorCode == msg.ErrorCodeWireGuardServerNotReady:
			temporary = ErrWireGuardServerNotReady
		case resp.ErrorCode == msg.ErrorCodeWireGuardRateLimited,
			resp.ErrorCode == "" && strings.HasPrefix(resp.Error, "WireGuard 注册/设备认证尝试过多，"):
			temporary = errWireGuardRateLimited
		}
		if temporary != nil {
			if strings.TrimSpace(cfg.WireGuardDeviceToken) != "" {
				c.setWireGuardError(errors.New(resp.Error))
			}
			return fmt.Errorf("%w: %s", temporary, resp.Error)
		}
		if strings.TrimSpace(cfg.WireGuardDeviceToken) != "" {
			_ = c.store.Update(func(next *config.ClientConfig) {
				next.WireGuardApprovalPending = false
			})
			if disconnectErr := c.DisconnectWireGuard(context.Background()); disconnectErr != nil {
				log.Warnf("设备认证失败后清理本地 WireGuard 数据面失败: %v", disconnectErr)
			}
			c.setWireGuardError(errors.New(resp.Error))
		}
		if err := wireGuardEnrollmentRejection(enrollmentToken != "", resp.Error); err != nil {
			return err
		}
		return errors.New(resp.Error)
	}
	if resp.WireGuardServerKey != "" {
		stale := false
		if err := c.store.Update(func(next *config.ClientConfig) {
			if !sameControlIdentity(cfg, *next) {
				stale = true
				return
			}
			// 只有首次注册默认开启。重新认证不能撤销用户主动断开的选择。
			if enrollmentToken != "" {
				next.WireGuardEnabled = true
				next.WireGuardAutoConnect = true
			}
			next.WireGuardServerKey = resp.WireGuardServerKey
			next.WireGuardEndpoint = resp.WireGuardEndpoint
			next.WireGuardAllowedIPs = append([]string(nil), resp.WireGuardAllowedIPs...)
			next.WireGuardAddress4 = resp.WireGuardAddress4
			next.WireGuardAddress6 = resp.WireGuardAddress6
			if resp.WireGuardKeepaliveSeconds > 0 {
				next.WireGuardKeepaliveSeconds = resp.WireGuardKeepaliveSeconds
			}
			next.WireGuardEnrollmentToken = ""
			if resp.WireGuardDeviceToken != "" {
				next.WireGuardDeviceToken = resp.WireGuardDeviceToken
			}
			if serverFingerprint != "" {
				next.WireGuardServerFingerprint = serverFingerprint
			}
			if resp.WireGuardUserID != "" {
				next.WireGuardUserID = resp.WireGuardUserID
			}
			if resp.WireGuardDeviceID != "" {
				next.WireGuardDeviceID = resp.WireGuardDeviceID
			}
			next.WireGuardOnly = resp.WireGuardOnly
			next.WireGuardApprovalPending = resp.WireGuardApprovalPending
		}); err != nil {
			return fmt.Errorf("保存 WireGuard 自动配置失败: %w", err)
		}
		if stale {
			return errors.New("设备注册信息已更换，忽略旧服务器的配置")
		}
	}

	active := c.Config()
	c.mu.Lock()
	c.retry = 0
	c.runID = resp.RunID
	c.server = resp.Server
	if active.ServerAddr == cfg.ServerAddr && active.ServerPort == cfg.ServerPort && strings.EqualFold(active.WireGuardServerFingerprint, serverFingerprint) {
		c.mcpIdentity = diagnosticIdentity(active)
	}
	if _, secure := conn.(*tls.Conn); secure && !resp.WireGuardApprovalPending && strings.HasPrefix(resp.MCPURL, "https://") {
		c.mcpURL = resp.MCPURL
	}
	c.mu.Unlock()
	return nil
}

// reportProxies 把配置里的隧道列表发送给服务端。
func (c *Client) reportProxies() error {
	cfg := c.store.Get()
	if cfg.WireGuardOnly {
		return nil
	}

	enabled := make([]*msg.ProxyConf, 0, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		if p == nil {
			continue
		}
		if p.LocalIP == "" {
			p.LocalIP = "127.0.0.1"
		}
		if p.Name == "" {
			p.Name = fmt.Sprintf("%s-%s-%d", hostname(), p.Type, p.LocalPort)
		}
		// 初始化本地状态
		c.setProxyStatus(p, false, "")
		if p.Enabled {
			enabled = append(enabled, p)
		}
	}

	return c.sendMsg(&msg.Message{Type: msg.TypeNewProxy, Proxies: enabled})
}

// setProxyStatus 更新某条隧道的客户端侧状态。
func (c *Client) setProxyStatus(p *msg.ProxyConf, online bool, errStr string) {
	c.proxyMu.Lock()
	defer c.proxyMu.Unlock()

	st, ok := c.proxies[p.Name]
	if !ok {
		st = &ProxyStatus{Name: p.Name}
		c.proxies[p.Name] = st
	}
	st.Type = p.Type
	st.LocalAddr = fmt.Sprintf("%s:%d", p.LocalIP, p.LocalPort)
	st.RemotePort = p.RemotePort
	st.RemoteAddr = ""
	st.Domain = ""
	st.Enabled = p.Enabled
	st.Online = online
	st.Error = errStr
	st.UpdatedAt = time.Now().UnixMilli()
	if p.CustomDomain != "" {
		st.Domain = p.CustomDomain
	}
}

// 服务端在 NAT 后面时可能只知道自己的内网 IP。端口以分配结果为准，
// 主机沿用客户端连接的地址。旧服务端不回传地址时仅可推导固定端口。
func (st *ProxyStatus) applyAddress(host, assigned string) {
	switch strings.ToLower(st.Type) {
	case "http", "https":
		if assigned != "" {
			st.Domain = assigned
		}
		st.RemoteAddr = st.Domain
	case "tcp", "udp":
		_, port, err := net.SplitHostPort(strings.TrimPrefix(assigned, "udp://"))
		if err == nil {
			if n, err := strconv.Atoi(port); err == nil && n > 0 && n <= 65535 {
				st.RemotePort = n
			}
		}
		if st.RemotePort > 0 {
			st.RemoteAddr = net.JoinHostPort(host, strconv.Itoa(st.RemotePort))
			if strings.EqualFold(st.Type, "udp") {
				st.RemoteAddr = "udp://" + st.RemoteAddr
			}
		}
	}
}

// removeProxyStatus 删除隧道状态。
func (c *Client) removeProxyStatus(name string) {
	c.proxyMu.Lock()
	delete(c.proxies, name)
	c.proxyMu.Unlock()
}

// ProxyStatuses 返回所有隧道状态快照。
func (c *Client) ProxyStatuses() []ProxyStatus {
	c.proxyMu.RLock()
	defer c.proxyMu.RUnlock()
	out := make([]ProxyStatus, 0, len(c.proxies))
	for _, s := range c.proxies {
		out = append(out, *s)
	}
	return out
}

// readLoop 读取服务端下行消息，阻塞直到连接断开。
func (c *Client) readLoop(conn net.Conn) error {
	host := c.Config().ServerAddr
	for {
		select {
		case <-c.closeCh:
			return errors.New("client closed")
		default:
		}

		m, err := msg.ReadMsg(conn)
		if err != nil {
			return err
		}
		switch m.Type {
		case msg.TypeMCPConfig, msg.TypeMCPReady, msg.TypeMCPQuery:
			c.handleMCP(conn, m)
		case msg.TypeReqWorkConn:
			workerCtx, ok := c.startWorker()
			if !ok {
				return errors.New("client closed")
			}
			go func(ctx context.Context, reqID, proxyName string) {
				defer c.workerWg.Done()
				c.handleReqWorkConn(ctx, reqID, proxyName)
			}(workerCtx, m.RunID, m.ProxyName)

		case msg.TypeNewProxyResp:
			if m.ProxyChangeID != "" {
				c.receiveMappingChange(conn, m)
				continue
			}
			online := m.Error == ""
			c.proxyMu.Lock()
			if st, ok := c.proxies[m.ProxyName]; ok {
				st.Online = online
				st.Error = m.Error
				if online {
					st.applyAddress(host, m.RemoteAddr)
				} else {
					st.RemoteAddr = ""
				}
				st.UpdatedAt = time.Now().UnixMilli()
			}
			c.proxyMu.Unlock()
			if online {
				log.Infof("隧道 %s 建立成功", m.ProxyName)
			} else {
				log.Warnf("隧道 %s 建立失败: %s", m.ProxyName, m.Error)
			}

		case msg.TypePing:
			if err := c.sendMsg(&msg.Message{Type: msg.TypePong}); err != nil {
				return err
			}

		case msg.TypeCloseProxy:
			if m.ProxyChangeID != "" {
				c.receiveMappingChange(conn, m)
				continue
			}
			c.removeProxyStatus(m.ProxyName)

		case msg.TypeCloseClient:
			log.Warnf("服务端要求关闭客户端连接: %s", m.Error)
			return errors.New("server closed client")

		default:
			log.Debugf("收到未知消息类型 %q", m.Type)
		}
	}
}

// handleReqWorkConn 响应服务端的工作连接请求：回连服务端并对接内网服务。
func (c *Client) handleReqWorkConn(ctx context.Context, reqID, proxyName string) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := c.store.Get()
	// 已绑定证书的客户端也必须保护工作连接首包中的全局令牌。
	workConn, err := dialControl(ctx, cfg)
	if err != nil {
		log.Warnf("回连服务端建立工作连接失败: %v", err)
		return
	}

	// 首包声明这是工作连接，携带 reqID（复用 RunID 字段）
	if ctx.Err() != nil {
		_ = workConn.Close()
		return
	}
	if err := msg.WriteMsg(workConn, &msg.Message{
		Type:  msg.TypeNewWorkConn,
		RunID: reqID,
		Token: cfg.Token,
	}); err != nil {
		_ = workConn.Close()
		log.Warnf("发送工作连接首包失败: %v", err)
		return
	}

	// 找到对应隧道的内网目标
	target, ptype, err := c.resolveTarget(proxyName)
	if err != nil {
		_ = workConn.Close()
		log.Debugf("解析隧道目标失败 %s: %v", proxyName, err)
		return
	}

	if strings.EqualFold(ptype, "udp") {
		c.handleUDPWorkConn(ctx, workConn, target, proxyName)
		return
	}
	c.handleTCPWorkConn(ctx, workConn, target, proxyName)
}

// resolveTarget 按隧道名找到内网地址与类型。
func (c *Client) resolveTarget(proxyName string) (string, string, error) {
	cfg := c.store.Get()
	for _, p := range cfg.Proxies {
		if p == nil {
			continue
		}
		name := p.Name
		if name == "" {
			name = fmt.Sprintf("%s-%s-%d", hostname(), p.Type, p.LocalPort)
		}
		if name == proxyName && p.Enabled {
			ip := p.LocalIP
			if ip == "" {
				ip = "127.0.0.1"
			}
			return net.JoinHostPort(ip, strconv.Itoa(p.LocalPort)), p.Type, nil
		}
	}
	return "", "", fmt.Errorf("未找到隧道 %q 的内网目标", proxyName)
}

// handleTCPWorkConn 把工作连接与内网 TCP 服务对接。
func (c *Client) handleTCPWorkConn(ctx context.Context, workConn net.Conn, target, proxyName string) {
	defer workConn.Close()

	dialer := net.Dialer{Timeout: 10 * time.Second}
	localConn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		log.Debugf("连接内网服务 %s 失败: %v", target, err)
		return
	}
	defer localConn.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = workConn.Close()
			_ = localConn.Close()
		case <-done:
		}
	}()
	defer close(done)

	c.addTraffic(proxyName, 1, 0, 0)

	// workConn(来自服务端) -> localConn 记为入站，反向为出站
	in, out := util.CopyBidirectional(localConn, workConn)
	c.addTraffic(proxyName, 0, uint64(in), uint64(out))
}

// handleUDPWorkConn 把工作连接与内网 UDP 服务对接。
func (c *Client) handleUDPWorkConn(ctx context.Context, workConn net.Conn, target, proxyName string) {
	defer workConn.Close()

	dialer := net.Dialer{Timeout: 10 * time.Second}
	localConn, err := dialer.DialContext(ctx, "udp", target)
	if err != nil {
		log.Debugf("连接内网 UDP 服务 %s 失败: %v", target, err)
		return
	}
	defer localConn.Close()

	c.addTraffic(proxyName, 1, 0, 0)
	var wg sync.WaitGroup
	var stopOnce sync.Once
	var inBytes, outBytes atomic.Uint64
	stop := func() {
		stopOnce.Do(func() {
			_ = localConn.Close()
			_ = workConn.Close()
		})
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
		}
	}()
	defer close(done)
	wg.Add(2)

	// 工作连接上的 TCP 字节流按帧还原为 UDP 数据报。
	go func() {
		defer wg.Done()
		defer stop()
		for {
			packet, err := msg.ReadDatagram(workConn)
			if err != nil {
				return
			}
			if _, err := localConn.Write(packet); err != nil {
				return
			}
			inBytes.Add(uint64(len(packet)))
		}
	}()

	// 每次 UDP Read 对应一个数据报，再封帧写入工作连接。
	go func() {
		defer wg.Done()
		defer stop()
		buf := make([]byte, msg.MaxDatagramPayload+20)
		for {
			n, err := localConn.Read(buf)
			if err != nil {
				return
			}
			if n > msg.MaxDatagramPayload {
				continue
			}
			if err := msg.WriteDatagram(workConn, buf[:n]); err != nil {
				return
			}
			outBytes.Add(uint64(n))
		}
	}()

	wg.Wait()
	c.addTraffic(proxyName, 0, inBytes.Load(), outBytes.Load())
}

// addTraffic 累加隧道统计。
func (c *Client) addTraffic(proxyName string, conns uint64, in, out uint64) {
	c.proxyMu.Lock()
	defer c.proxyMu.Unlock()
	if st, ok := c.proxies[proxyName]; ok {
		st.Conns += conns
		st.TrafficIn += in
		st.TrafficOut += out
		st.UpdatedAt = time.Now().UnixMilli()
	}
}

// sendMsg 线程安全地写控制连接。
func (c *Client) sendMsg(m *msg.Message) error {
	return c.sendOn(nil, m)
}

// 诊断结果只允许写回发起请求的控制连接，重连后不重放。
func (c *Client) sendOn(expected net.Conn, m *msg.Message) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil || (expected != nil && conn != expected) {
		return errors.New("未连接服务端")
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := msg.WriteMsg(conn, m)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

// Reload 应用新配置：断开当前连接以触发重连并重新上报隧道。
func (c *Client) Reload() {
	log.Infof("应用新配置，重新建立连接")
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.NotifyReload()
}

// Close 关闭客户端。
func (c *Client) beginSession(conn net.Conn) bool {
	c.workerMu.Lock()
	defer c.workerMu.Unlock()
	if c.closing {
		return false
	}
	c.sessionCtx, c.sessionCancel = context.WithCancel(context.Background())
	c.sessionWg.Add(1)
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
	return true
}

// endSession 在控制连接退出时取消本会话启动的所有工作连接。
func (c *Client) endSession() {
	c.workerMu.Lock()
	cancel := c.sessionCancel
	c.sessionCtx = nil
	c.sessionCancel = nil
	c.workerMu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.diagnostics.StopPublic()
	c.mu.Lock()
	c.conn = nil
	c.mcpURL = ""
	c.mcpIdentity = ""
	c.runID = ""
	c.mu.Unlock()
	// 旧会话断开后，自动分配的端口可能已由别的客户端使用。
	c.proxyMu.Lock()
	clear(c.proxies)
	c.proxyMu.Unlock()
	c.sessionWg.Done()
}

// startWorker 保证 Close 开始等待后不会再有新的 WaitGroup.Add，并继承当前会话的取消信号。
func (c *Client) startWorker() (context.Context, bool) {
	c.workerMu.Lock()
	defer c.workerMu.Unlock()
	if c.closing || c.sessionCtx == nil {
		return nil, false
	}
	c.workerWg.Add(1)
	return c.sessionCtx, true
}

// Close 关闭客户端，并按「会话读取协程 -> 工作连接协程」顺序等待退出。
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.workerMu.Lock()
		c.closing = true
		close(c.closeCh)
		cancel := c.sessionCancel
		c.mu.Lock()
		conn := c.conn
		c.conn = nil
		c.mu.Unlock()
		c.workerMu.Unlock()

		if cancel != nil {
			cancel()
		}
		if conn != nil {
			_ = conn.Close()
		}
		// readLoop 退出前可能正在启动工作协程；先等它退出，之后再 Wait workerWg。
		c.sessionWg.Wait()
		c.workerWg.Wait()
		c.diagnostics.WaitMaintenance()
		if err := c.DisconnectWireGuard(context.Background()); err != nil {
			log.Warnf("退出时清理 WireGuard 失败: %v", err)
			if c.hasPendingWireGuardRestore() {
				if err := c.DisconnectWireGuard(context.Background()); err != nil {
					log.Warnf("退出时重试恢复网络失败: %v", err)
				}
			}
		}
		c.setStatus(StatusDisconnected, "")
		log.Infof("客户端已关闭")
	})
}

// hostname 返回本机主机名，失败时给一个稳定回退值。
func hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "client"
	}
	return h
}
