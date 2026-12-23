// Package server 实现内网穿透服务端：
// 接受客户端控制连接与工作连接、管理多客户端与多隧道、
// 对外监听远端端口并把流量经工作连接转发回客户端内网服务，
// 同时提供 Web 管理面板。
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/log"
	"tunnel/internal/msg"
	"tunnel/internal/util"
	"tunnel/internal/wireguard"
)

// Version 程序版本号。
const Version = "1.0.0"

// maxFirstMsgLen 是 bindPort 上首包的长度上限。登录包只有几十字节，
// 鉴权前没必要按协议的 4 MiB 上限预分配。
const maxFirstMsgLen = 64 << 10

// guardConn 兜住连接处理 goroutine 里的 panic。
// 服务端解析的都是公网来的原始字节，一个越界就把整个进程带走，
// 在 systemd 下会变成崩溃-重启循环。
func guardConn(where string) {
	if r := recover(); r != nil {
		log.Errorf("%s 处理协程 panic，已隔离该连接: %v", where, r)
	}
}

type portKey struct {
	network string
	port    int
}

// pendingWork 表示一次工作连接请求的接收方生命周期。
type pendingWork struct {
	conn chan net.Conn
	done chan struct{}
}

// Server 服务端实例。
type Server struct {
	store                    *config.Store[config.ServerConfig]
	wireguardRegistry        *wireguard.Registry
	wireguardRegistryErr     error
	wireguardBackend         wireguard.Backend
	wireguardBackendErr      error
	wireguardNetwork         *wireguard.LinuxNetworkManager
	wireguardNetworkErr      error
	wireguardNetworkSnapshot wireguard.NetworkSnapshot

	wireGuardAuthLimiter  wireGuardAuthLimiter
	wireguardStateMu      sync.Mutex
	wireguardLastState    wireguard.State
	wireguardSyncPending  bool
	controlTLSOnce        sync.Once
	controlTLSConfig      *tls.Config
	controlTLSFingerprint string
	controlTLSErr         error

	egress                    egressState
	wireguardDiagnosticsCache wireGuardDiagnosticsCache

	bindListener net.Listener
	mcp          mcpService
	vhostHTTP    net.Listener // HTTP 域名路由监听
	vhostHTTPS   net.Listener // HTTPS 域名路由监听（TLS 透传，按 SNI 路由）

	ctlHub *ControlHub

	// 待匹配的工作连接：reqID -> 一次性投递状态。
	pendingMu   sync.Mutex
	pendingWork map[string]*pendingWork

	// 远端端口占用登记：传输协议 + 端口 -> 拥有者 runID。
	// TCP 与 UDP 是不同的端口空间，允许同一数字端口分别承载两种协议。
	portMu   sync.Mutex
	portUsed map[portKey]string

	// HTTP 域名路由表：host -> *Proxy
	vhostMu      sync.RWMutex
	vhostHTTPmap map[string]*Proxy
	// HTTPS 域名路由表：SNI -> *Proxy（TLS 透传，服务端不解密）
	vhostHTTPSmap map[string]*Proxy

	closeCh chan struct{}
	closed  bool
	closeMu sync.Mutex
}

// New 创建服务端实例。
func New(store *config.Store[config.ServerConfig]) *Server {
	cfg := store.Get()
	log.SetLevel(log.ParseLevel(cfg.LogLevel))
	registry, err := wireguard.NewRegistryWithGateways(cfg.WireGuardStatePath, cfg.WireGuardIPv4Pool,
		cfg.WireGuardIPv6Pool, cfg.WireGuardIPv4Address, cfg.WireGuardIPv6Address)
	if err != nil {
		log.Errorf("初始化 WireGuard 控制面失败: %v", err)
	}
	registryErr := err
	var backend wireguard.Backend
	var backendErr error
	var networkManager *wireguard.LinuxNetworkManager
	var networkErr error
	if cfg.WireGuardEnableForwarding || cfg.WireGuardEnableNAT {
		networkManager = wireguard.NewLinuxNetworkManager()
	}
	// 设备状态冲突时必须在创建或修改内核网卡前停止。
	if registryErr == nil && strings.TrimSpace(cfg.WireGuardInterface) != "" {
		addresses := make([]string, 0, 2)
		if strings.TrimSpace(cfg.WireGuardIPv4Address) != "" {
			addresses = append(addresses, cfg.WireGuardIPv4Address)
		}
		if strings.TrimSpace(cfg.WireGuardIPv6Address) != "" {
			addresses = append(addresses, cfg.WireGuardIPv6Address)
		}
		backend, backendErr = wireguard.NewBackend(wireguard.BackendConfig{
			InterfaceName:  cfg.WireGuardInterface,
			PrivateKeyPath: cfg.WireGuardPrivateKeyPath,
			ListenPort:     cfg.WireGuardListenPort,
			Addresses:      addresses,
		})
		if backendErr != nil {
			log.Errorf("初始化 WireGuard 数据面失败: %v", backendErr)
		}
	}
	return &Server{
		store:                store,
		wireguardRegistry:    registry,
		wireguardRegistryErr: registryErr,
		wireguardBackend:     backend,
		wireguardBackendErr:  backendErr,
		wireguardNetwork:     networkManager,
		wireguardNetworkErr:  networkErr,
		ctlHub:               newControlHub(),
		pendingWork:          make(map[string]*pendingWork),
		portUsed:             make(map[portKey]string),
		vhostHTTPmap:         make(map[string]*Proxy),
		vhostHTTPSmap:        make(map[string]*Proxy),
		closeCh:              make(chan struct{}),
	}
}

// Config 返回当前服务端配置。
func (s *Server) Config() config.ServerConfig { return s.store.Get() }

// Hub 暴露控制中枢给面板使用。
func (s *Server) Hub() *ControlHub { return s.ctlHub }

// WireGuardRegistry 返回服务端 WireGuard 控制面状态。
func (s *Server) WireGuardRegistry() *wireguard.Registry { return s.wireguardRegistry }

func wireGuardConfigured(cfg config.ServerConfig) bool {
	return strings.TrimSpace(cfg.WireGuardInterface) != "" ||
		strings.TrimSpace(cfg.WireGuardPrivateKeyPath) != "" ||
		strings.TrimSpace(cfg.WireGuardEndpoint) != "" ||
		strings.TrimSpace(cfg.WireGuardWANInterface) != "" ||
		cfg.WireGuardEnableForwarding || cfg.WireGuardEnableNAT || cfg.WireGuardEnableIPv6
}

func (s *Server) wireGuardReadinessError(cfg config.ServerConfig) error {
	if s.wireguardRegistryErr != nil {
		return fmt.Errorf("初始化 WireGuard 控制面失败: %w", s.wireguardRegistryErr)
	}
	if s.wireguardRegistry == nil {
		return errors.New("WireGuard 控制面未初始化")
	}
	if s.wireguardBackendErr != nil {
		return fmt.Errorf("WireGuard 数据面不可用: %w", s.wireguardBackendErr)
	}
	if strings.TrimSpace(cfg.WireGuardInterface) == "" || s.wireguardBackend == nil {
		return errors.New("WireGuard 服务端数据面未启用；管理员需要先为现有配置执行 -setup-wireguard 并重启服务")
	}
	if strings.TrimSpace(cfg.WireGuardPrivateKeyPath) == "" {
		return errors.New("WireGuard 服务端私钥路径未配置")
	}
	if _, err := wireguard.PublicKeyFromPrivateKeyFile(cfg.WireGuardPrivateKeyPath); err != nil {
		return fmt.Errorf("WireGuard 服务端私钥不可用: %w", err)
	}
	if strings.TrimSpace(cfg.WireGuardEndpoint) == "" {
		return errors.New("WireGuard 公网 endpoint 未配置")
	}
	if _, err := wireGuardClientAllowedIPs(cfg); err != nil {
		return err
	}
	return nil
}

// WireGuardReady reports whether the control plane can safely issue device invitations.
func (s *Server) WireGuardReady() error {
	return s.wireGuardReadinessError(s.store.Get())
}

func isWireGuardAuthenticationFailure(err error) bool {
	return errors.Is(err, wireguard.ErrInvalidEnrollmentToken) ||
		errors.Is(err, wireguard.ErrInvalidDeviceToken) ||
		errors.Is(err, wireguard.ErrInvalidKey)
}

func (s *Server) syncWireGuard(state wireguard.State) error {
	return s.applyWireGuardState(state, false)
}

func (s *Server) applyWireGuardState(state wireguard.State, retryOnly bool) error {
	if s.wireguardBackend == nil {
		return nil
	}
	s.wireguardStateMu.Lock()
	defer s.wireguardStateMu.Unlock()
	if retryOnly && !s.wireguardSyncPending {
		return nil
	}
	// 管理请求可能乱序抵达同步锁。以锁内最新持久化状态为准，
	// 不能让排队的旧快照重新启用已撤销的 peer。
	if s.wireguardRegistry != nil {
		state = s.wireguardRegistry.Snapshot()
	}
	err := s.wireguardBackend.Sync(state)
	s.wireguardSyncPending = err != nil
	// 即使内核同步暂时失败，控制连接也应立即遵守撤销、禁用和换钥结果。
	for deviceID, oldDevice := range s.wireguardLastState.Devices {
		current, ok := state.Devices[deviceID]
		if !ok || (oldDevice.Enabled && !current.Enabled) ||
			(oldDevice.RevokedAt == nil && current.RevokedAt != nil) ||
			oldDevice.PublicKey != current.PublicKey {
			if s.ctlHub != nil {
				s.ctlHub.CloseWireGuardDevice(deviceID)
			}
		}
	}
	s.wireguardLastState = wireguard.State{Devices: make(map[string]wireguard.Device, len(state.Devices))}
	for deviceID, device := range state.Devices {
		device.AllowedIPs = append([]string(nil), device.AllowedIPs...)
		s.wireguardLastState.Devices[deviceID] = device
	}
	return err
}

func (s *Server) enrollWireGuard(m *msg.Message, cfg config.ServerConfig) (msg.Message, error) {
	if err := s.wireGuardReadinessError(cfg); err != nil {
		return msg.Message{}, err
	}
	serverKey, err := wireguard.PublicKeyFromPrivateKeyFile(cfg.WireGuardPrivateKeyPath)
	if err != nil {
		return msg.Message{}, err
	}
	if strings.TrimSpace(m.WireGuardEnrollmentToken) == "" || strings.TrimSpace(m.WireGuardPublicKey) == "" {
		return msg.Message{}, errors.New("WireGuard 自动注册缺少邀请码或公钥")
	}
	clientAllowedIPs, err := wireGuardClientAllowedIPs(cfg)
	if err != nil {
		return msg.Message{}, err
	}
	device, deviceToken, err := s.wireguardRegistry.ConsumeEnrollmentWithDeviceTokenAndApproval(
		m.WireGuardEnrollmentToken, m.WireGuardUserID, m.WireGuardDeviceID, m.WireGuardPublicKey, cfg.WireGuardRequireApproval,
	)
	if err != nil {
		return msg.Message{}, err
	}
	if err := s.syncWireGuard(wireguard.State{}); err != nil {
		_ = s.wireguardRegistry.Revoke(device.ID)
		_ = s.syncWireGuard(wireguard.State{})
		return msg.Message{}, fmt.Errorf("同步 WireGuard peer 失败: %w", err)
	}
	return msg.Message{
		WireGuardServerKey:        serverKey,
		WireGuardEndpoint:         cfg.WireGuardEndpoint,
		WireGuardAllowedIPs:       clientAllowedIPs,
		WireGuardAddress4:         clientAddressCIDR(device.Address4, 32),
		WireGuardAddress6:         clientAddressCIDR(device.Address6, 128),
		WireGuardKeepaliveSeconds: 25,
		WireGuardDeviceToken:      deviceToken,
		WireGuardUserID:           device.UserID,
		WireGuardDeviceID:         device.ID,
		WireGuardApprovalPending:  device.ApprovalStatus == "pending",
	}, nil
}

// authenticateWireGuardDevice refreshes the server-controlled peer settings for
// an already enrolled device without requiring the shared server access token.
func (s *Server) authenticateWireGuardDevice(m *msg.Message, cfg config.ServerConfig) (msg.Message, error) {
	if err := s.wireGuardReadinessError(cfg); err != nil {
		return msg.Message{}, err
	}
	if strings.TrimSpace(m.WireGuardDeviceToken) == "" || strings.TrimSpace(m.WireGuardPublicKey) == "" {
		return msg.Message{}, wireguard.ErrInvalidDeviceToken
	}
	device, err := s.wireguardRegistry.AuthenticateDeviceToken(m.WireGuardDeviceToken, m.WireGuardPublicKey)
	if err != nil {
		return msg.Message{}, err
	}
	serverKey, err := wireguard.PublicKeyFromPrivateKeyFile(cfg.WireGuardPrivateKeyPath)
	if err != nil {
		return msg.Message{}, err
	}
	clientAllowedIPs, err := wireGuardClientAllowedIPs(cfg)
	if err != nil {
		return msg.Message{}, err
	}
	return msg.Message{
		WireGuardServerKey:        serverKey,
		WireGuardEndpoint:         cfg.WireGuardEndpoint,
		WireGuardAllowedIPs:       clientAllowedIPs,
		WireGuardAddress4:         clientAddressCIDR(device.Address4, 32),
		WireGuardAddress6:         clientAddressCIDR(device.Address6, 128),
		WireGuardKeepaliveSeconds: 25,
		WireGuardUserID:           device.UserID,
		WireGuardDeviceID:         device.ID,
		WireGuardApprovalPending:  device.ApprovalStatus == "pending",
	}, nil
}

func wireGuardClientAllowedIPs(cfg config.ServerConfig) ([]string, error) {
	allowed := make([]string, 0, 2)
	if value := strings.TrimSpace(cfg.WireGuardIPv4Address); value != "" {
		ip, _, err := net.ParseCIDR(value)
		if err != nil || ip.To4() == nil {
			return nil, fmt.Errorf("WireGuard 服务端 IPv4 地址无效: %q", value)
		}
		allowed = append(allowed, ip.To4().String()+"/32")
	}
	if cfg.WireGuardEnableIPv6 {
		if value := strings.TrimSpace(cfg.WireGuardIPv6Address); value != "" {
			ip, _, err := net.ParseCIDR(value)
			if err != nil || ip.To4() != nil {
				return nil, fmt.Errorf("WireGuard 服务端 IPv6 地址无效: %q", value)
			}
			allowed = append(allowed, ip.String()+"/128")
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("WireGuard 服务端未配置可下发的隧道网关地址")
	}
	return allowed, nil
}

func clientAddressCIDR(address string, bits int) string {
	if strings.TrimSpace(address) == "" {
		return ""
	}
	return strings.TrimSpace(address) + "/" + strconv.Itoa(bits)
}

// Run 启动所有监听并阻塞运行，直到出错或被 Close。
func (s *Server) Run() error {
	cfg := s.store.Get()
	if wireGuardConfigured(cfg) {
		if err := s.wireGuardReadinessError(cfg); err != nil {
			return fmt.Errorf("WireGuard 服务端配置不完整: %w", err)
		}
		if err := s.ensureControlTLS(); err != nil {
			return fmt.Errorf("WireGuard 普通用户接入要求有效的控制连接 TLS 身份: %w", err)
		}
		if err := s.syncWireGuard(wireguard.State{}); err != nil {
			return fmt.Errorf("同步 WireGuard peer 失败: %w", err)
		}
	}
	if cfg.WireGuardEnableForwarding || cfg.WireGuardEnableNAT {
		if s.wireguardNetworkErr != nil {
			return fmt.Errorf("初始化 Linux 网络 backend 失败: %w", s.wireguardNetworkErr)
		}
		if s.wireguardNetwork == nil {
			return errors.New("Linux 网络 backend 未初始化")
		}
		snapshot, err := s.wireguardNetwork.Apply(context.Background(), wireguard.LinuxNetworkConfig{
			WANInterface:       cfg.WireGuardWANInterface,
			WireGuardInterface: cfg.WireGuardInterface,
			IPv4Network:        cfg.WireGuardIPv4Pool,
			IPv6Network:        cfg.WireGuardIPv6Pool,
			EnableForwarding:   cfg.WireGuardEnableForwarding || cfg.WireGuardEnableNAT,
			EnableNAT:          cfg.WireGuardEnableNAT,
			EnableIPv6:         cfg.WireGuardEnableIPv6,
		})
		if err != nil {
			return fmt.Errorf("应用 Linux 网络配置失败: %w", err)
		}
		s.wireguardNetworkSnapshot = snapshot
	}
	vhostBindAddr := strings.TrimSpace(cfg.VhostBindAddr)
	if vhostBindAddr == "" {
		vhostBindAddr = "127.0.0.1"
	}

	addr := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.BindPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("监听客户端端口 %s 失败: %w", addr, err)
	}
	s.bindListener = ln
	if err := s.startMCP(cfg); err != nil {
		// 独立入口配置异常时保持管理面板可用，以便直接修复。
		log.Errorf("公网 MCP 未启动，请在服务端配置中修复: %v", err)
	}
	log.Infof("服务端已启动，客户端接入端口 %s", addr)

	// HTTP 域名路由
	if cfg.VhostHTTPPort > 0 {
		if vl, err := net.Listen("tcp", net.JoinHostPort(vhostBindAddr, strconv.Itoa(cfg.VhostHTTPPort))); err == nil {
			s.vhostHTTP = vl
			go s.acceptVHostHTTP(vl)
			log.Infof("HTTP 域名路由监听 :%d", cfg.VhostHTTPPort)
		} else {
			log.Warnf("HTTP 域名路由 :%d 监听失败: %v", cfg.VhostHTTPPort, err)
		}
	}

	// HTTPS 域名路由（TLS 透传，按 SNI 路由）
	if cfg.VhostHTTPSPort > 0 {
		if vl, err := net.Listen("tcp", net.JoinHostPort(vhostBindAddr, strconv.Itoa(cfg.VhostHTTPSPort))); err == nil {
			s.vhostHTTPS = vl
			go s.acceptVHostHTTPS(vl)
			log.Infof("HTTPS 域名路由监听 :%d", cfg.VhostHTTPSPort)
		} else {
			log.Warnf("HTTPS 域名路由 :%d 监听失败: %v", cfg.VhostHTTPSPort, err)
		}
	}

	s.reconcileWireGuardEgress(false)
	go s.acceptLoop(ln)
	s.startWireGuardStatsPoll()
	if wireGuardConfigured(cfg) {
		go s.logWireGuardDiagnostics()
	}

	<-s.closeCh
	return nil
}

func (s *Server) startWireGuardStatsPoll() {
	if s.wireguardBackend == nil || s.wireguardRegistry == nil {
		return
	}
	backend, hasStats := s.wireguardBackend.(wireguard.StatsBackend)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.closeCh:
				return
			case <-ticker.C:
				if err := s.applyWireGuardState(wireguard.State{}, true); err != nil {
					log.Errorf("重试同步 WireGuard peer 失败: %v", err)
				}
				if !hasStats {
					continue
				}
				if changed, resetErr := s.wireguardRegistry.ResetExpiredQuotas(time.Now()); resetErr != nil {
					log.Errorf("重置 WireGuard 周期配额失败: %v", resetErr)
				} else if changed {
					if syncErr := s.syncWireGuard(wireguard.State{}); syncErr != nil {
						log.Errorf("周期配额重置后恢复 WireGuard peer 失败: %v", syncErr)
					}
				}
				stats, err := backend.PeerStats()
				if err != nil {
					log.Debugf("读取 WireGuard peer 统计失败: %v", err)
					continue
				}
				for _, peer := range stats {
					if peer.LastHandshake.IsZero() {
						continue
					}
					err := s.wireguardRegistry.RecordPeerStats(peer.PublicKey, peer.LastHandshake, peer.ReceiveBytes, peer.TransmitBytes)
					if errors.Is(err, wireguard.ErrQuotaExceeded) {
						// 配额超限会原子禁用该用户的全部设备；立即同步 peer，
						// 不等待下一轮轮询，避免继续转发超额流量。
						if syncErr := s.syncWireGuard(wireguard.State{}); syncErr != nil {
							log.Errorf("配额超限后撤销 WireGuard peer 失败: %v", syncErr)
						}
						continue
					}
					if err != nil && !errors.Is(err, wireguard.ErrDeviceDisabled) {
						log.Debugf("保存 WireGuard peer 统计失败: %v", err)
					}
				}
			}
		}
	}()
}

// acceptLoop 接受客户端连接，读取首包类型后分发。
func (s *Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosed() {
				return
			}
			// 不再按 Temporary() 分流：Go 把 EMFILE/ENFILE 也算临时错误，
			// 于是 fd 耗尽时这里会 100% CPU 空转且一条日志都不打。
			log.Errorf("接受连接失败，1 秒后重试: %v", err)
			time.Sleep(time.Second)
			continue
		}
		go s.handleNewConn(conn)
	}
}

// handleNewConn 读取首包，区分控制连接（login）与工作连接（newWorkConn）。
func (s *Server) handleNewConn(conn net.Conn) {
	defer guardConn("首包")

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	// TLS ClientHello starts with 0x16; the legacy length-prefixed protocol
	// starts with 0x00 for every allowed first-message size.
	var firstByte [1]byte
	if _, err := io.ReadFull(conn, firstByte[:]); err != nil {
		log.Debugf("读取首包标识失败 %s: %v", conn.RemoteAddr(), err)
		_ = conn.Close()
		return
	}
	conn = &replayFirstByteConn{Conn: conn, first: firstByte[0], pending: true}
	if firstByte[0] == 0x16 {
		if err := s.ensureControlTLS(); err != nil {
			log.Warnf("拒绝 TLS 控制连接 %s: %v", conn.RemoteAddr(), err)
			_ = conn.Close()
			return
		}
		tlsConn := tls.Server(conn, s.controlTLSConfig)
		if err := tlsConn.Handshake(); err != nil {
			log.Debugf("控制连接 TLS 握手失败 %s: %v", conn.RemoteAddr(), err)
			_ = conn.Close()
			return
		}
		conn = tlsConn
	}

	// 首包此时尚未鉴权，用小上限读取，避免未认证连接按 4 MiB 预分配内存
	first := &msg.Message{}
	err := msg.ReadMsgLimit(conn, first, maxFirstMsgLen)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		log.Debugf("读取首包失败 %s: %v", conn.RemoteAddr(), err)
		_ = conn.Close()
		return
	}

	switch first.Type {
	case msg.TypeLogin:
		s.handleLogin(conn, first)
	case msg.TypeNewWorkConn:
		s.handleWorkConn(conn, first)
	default:
		log.Warnf("未知首包类型 %q from %s", first.Type, conn.RemoteAddr())
		_ = msg.WriteMsg(conn, &msg.Message{Type: msg.TypeLoginResp, Error: "invalid first packet"})
		_ = conn.Close()
	}
}

// handleLogin 处理客户端登录，建立控制连接。
func (s *Server) handleLogin(conn net.Conn, m *msg.Message) {
	cfg := s.store.Get()
	remote := conn.RemoteAddr().String()
	remoteIP, _, splitErr := net.SplitHostPort(remote)
	if splitErr != nil {
		remoteIP = remote
	}

	hasEnrollment := strings.TrimSpace(m.WireGuardEnrollmentToken) != ""
	hasDeviceToken := strings.TrimSpace(m.WireGuardDeviceToken) != ""
	if hasEnrollment && hasDeviceToken {
		_ = msg.WriteMsg(conn, &msg.Message{Type: msg.TypeLoginResp, Error: "首次注册不能同时提交邀请码和设备凭证"})
		_ = conn.Close()
		return
	}
	usesWireGuardCredential := hasEnrollment || hasDeviceToken
	hasGlobalToken := cfg.Token != "" && m.Token == cfg.Token
	tokenAuthorized := cfg.Token == "" || hasGlobalToken
	wireguardOnly := usesWireGuardCredential && !hasGlobalToken
	if usesWireGuardCredential {
		// Any WireGuard credential is secret material and must be sent over TLS,
		// even if the same request also carries the legacy global token.
		if _, ok := conn.(*tls.Conn); !ok {
			_ = msg.WriteMsg(conn, &msg.Message{
				Type:  msg.TypeLoginResp,
				Error: "WireGuard 设备注册必须使用邀请码绑定的 TLS 安全连接，请管理员重新生成邀请码",
			})
			_ = conn.Close()
			return
		}
		if err := s.wireGuardReadinessError(cfg); err != nil {
			_ = msg.WriteMsg(conn, &msg.Message{
				Type:      msg.TypeLoginResp,
				Error:     err.Error(),
				ErrorCode: msg.ErrorCodeWireGuardServerNotReady,
			})
			_ = conn.Close()
			return
		}
	}
	if !tokenAuthorized && !usesWireGuardCredential {
		log.Warnf("令牌校验失败 from %s", remote)
		_ = msg.WriteMsg(conn, &msg.Message{Type: msg.TypeLoginResp, Error: "token 不正确"})
		_ = conn.Close()
		return
	}

	var enrollmentResp msg.Message
	if usesWireGuardCredential {
		if allowed, wait := s.wireGuardAuthLimiter.allow(remoteIP); !allowed {
			_ = msg.WriteMsg(conn, &msg.Message{
				Type:      msg.TypeLoginResp,
				Error:     fmt.Sprintf("WireGuard 注册/设备认证尝试过多，请 %d 秒后重试", int(wait.Seconds())+1),
				ErrorCode: msg.ErrorCodeWireGuardRateLimited,
			})
			_ = conn.Close()
			return
		}
		var err error
		if hasEnrollment {
			enrollmentResp, err = s.enrollWireGuard(m, cfg)
		} else {
			enrollmentResp, err = s.authenticateWireGuardDevice(m, cfg)
		}
		if err != nil {
			if isWireGuardAuthenticationFailure(err) {
				s.wireGuardAuthLimiter.fail(remoteIP)
			}
			log.Warnf("WireGuard 设备认证失败 from %s: %v", remote, err)
			_ = msg.WriteMsg(conn, &msg.Message{Type: msg.TypeLoginResp, Error: err.Error()})
			_ = conn.Close()
			return
		}
		s.wireGuardAuthLimiter.success(remoteIP)
	}

	if enrollmentResp.WireGuardDeviceID != "" {
		m.WireGuardDeviceID = enrollmentResp.WireGuardDeviceID
		m.WireGuardUserID = enrollmentResp.WireGuardUserID
	}
	runID := util.RandomToken(8)
	ctl := newControl(s, runID, conn, m, wireguardOnly)
	if _, secure := conn.(*tls.Conn); secure && (hasGlobalToken || usesWireGuardCredential) && !enrollmentResp.WireGuardApprovalPending {
		ctl.mcpAllowed = true
		ctl.mcpDeviceID = enrollmentResp.WireGuardDeviceID
	}

	// 同一客户端（以 hostname+ip 标识）重复登录时，踢掉旧的
	if old := s.ctlHub.GetByFingerprint(ctl.fingerprint()); old != nil && old.runID != runID {
		log.Infof("客户端 %s 重复登录，关闭旧连接", ctl.fingerprint())
		old.Close()
	}

	if err := s.registerControl(ctl, enrollmentResp.WireGuardDeviceID); err != nil {
		_ = msg.WriteMsg(conn, &msg.Message{Type: msg.TypeLoginResp, Error: err.Error()})
		_ = conn.Close()
		return
	}

	resp := &msg.Message{
		Type:              msg.TypeLoginResp,
		RunID:             runID,
		Server:            fmt.Sprintf("%s:%d", cfg.BindAddr, cfg.BindPort),
		WireGuardOnly:     wireguardOnly,
		WireGuardUserID:   enrollmentResp.WireGuardUserID,
		WireGuardDeviceID: enrollmentResp.WireGuardDeviceID,
	}
	resp.WireGuardServerKey = enrollmentResp.WireGuardServerKey
	resp.WireGuardEndpoint = enrollmentResp.WireGuardEndpoint
	resp.WireGuardAllowedIPs = enrollmentResp.WireGuardAllowedIPs
	resp.WireGuardAddress4 = enrollmentResp.WireGuardAddress4
	resp.WireGuardAddress6 = enrollmentResp.WireGuardAddress6
	resp.WireGuardKeepaliveSeconds = enrollmentResp.WireGuardKeepaliveSeconds
	resp.WireGuardDeviceToken = enrollmentResp.WireGuardDeviceToken
	resp.WireGuardApprovalPending = enrollmentResp.WireGuardApprovalPending
	if ctl.mcpAllowed {
		resp.MCPURL = s.mcp.publicURL()
	}
	if err := msg.WriteMsg(conn, resp); err != nil {
		log.Errorf("发送登录响应失败: %v", err)
		s.ctlHub.Unregister(ctl)
		_ = conn.Close()
		return
	}

	log.Infof("客户端已接入: name=%s os=%s arch=%s ip=%s runID=%s wireguardOnly=%t",
		m.Hostname, m.OS, m.Arch, remote, runID, wireguardOnly)

	ctl.Run() // 阻塞，直到连接断开
}

// 认证和注册之间可能发生撤销。将最终检查与会话登记放入同步锁，
// 保证撤销要么拒绝此次登录，要么能在控制中枢中找到并关闭它。
func (s *Server) registerControl(ctl *Control, deviceID string) error {
	if deviceID == "" {
		return s.ctlHub.Register(ctl)
	}
	s.wireguardStateMu.Lock()
	defer s.wireguardStateMu.Unlock()
	device, err := s.wireguardRegistry.Get(deviceID)
	if err != nil {
		return err
	}
	if device.RevokedAt != nil {
		return wireguard.ErrRevoked
	}
	if !device.Enabled && device.ApprovalStatus != "pending" {
		return wireguard.ErrDeviceDisabled
	}
	if device.PublicKey != ctl.info.WireGuardPublicKey {
		return wireguard.ErrInvalidDeviceToken
	}
	return s.ctlHub.Register(ctl)
}

// handleWorkConn 把新到达的工作连接按 reqID 投递给等待方。
func (s *Server) handleWorkConn(conn net.Conn, m *msg.Message) {
	cfg := s.store.Get()
	if cfg.Token != "" && m.Token != cfg.Token {
		log.Warnf("工作连接令牌校验失败 from %s", conn.RemoteAddr())
		_ = conn.Close()
		return
	}

	s.pendingMu.Lock()
	pending, ok := s.pendingWork[m.RunID] // 复用 RunID 字段承载 reqID
	if ok {
		delete(s.pendingWork, m.RunID)
	}
	s.pendingMu.Unlock()

	if !ok {
		log.Debugf("收到无主工作连接 reqID=%s，关闭", m.RunID)
		_ = conn.Close()
		return
	}

	// 请求方退出（超时、取消或控制连接关闭）时 done 会立即关闭，
	// 迟到的工作连接不再依赖固定等待时间，直接释放 fd。
	select {
	case pending.conn <- conn:
	case <-pending.done:
		_ = conn.Close()
	}
}

// GetWorkConn 向指定客户端请求一条工作连接，并等待其回连。
// proxyName 用于客户端侧日志。超时未返回则报错。
func (s *Server) GetWorkConn(ctl *Control, proxyName string, timeout time.Duration) (net.Conn, error) {
	return s.GetWorkConnWithCancel(ctl, proxyName, timeout, nil)
}

// GetWorkConnWithCancel 请求工作连接，并在隧道关闭时取消等待。
// 使用无缓冲投递 channel，确保超时与迟到连接竞争时无人接收的连接会被关闭。
func (s *Server) GetWorkConnWithCancel(ctl *Control, proxyName string, timeout time.Duration, cancel <-chan struct{}) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	reqID := util.RandomToken(8)
	pending := &pendingWork{
		conn: make(chan net.Conn),
		done: make(chan struct{}),
	}

	s.pendingMu.Lock()
	s.pendingWork[reqID] = pending
	s.pendingMu.Unlock()

	defer func() {
		close(pending.done)
		s.pendingMu.Lock()
		if s.pendingWork[reqID] == pending {
			delete(s.pendingWork, reqID)
		}
		s.pendingMu.Unlock()
	}()

	// 提前创建定时器，连接投递与取消同时就绪时可以检查超时是否已生效。
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-cancel:
		return nil, errors.New("隧道已关闭")
	default:
	}
	select {
	case <-ctl.closed:
		return nil, errors.New("客户端连接已关闭")
	default:
	}

	if err := ctl.SendMsg(&msg.Message{Type: msg.TypeReqWorkConn, RunID: reqID, ProxyName: proxyName}); err != nil {
		return nil, fmt.Errorf("请求工作连接失败: %w", err)
	}

	select {
	case conn := <-pending.conn:
		// select 在多个 channel 同时就绪时会随机选择。连接接收成功后再次检查
		// 取消、控制连接关闭和超时状态，确保已经取消的请求不会接管迟到连接。
		select {
		case <-cancel:
			_ = conn.Close()
			return nil, errors.New("隧道已关闭")
		default:
		}
		select {
		case <-ctl.closed:
			_ = conn.Close()
			return nil, errors.New("客户端连接已关闭")
		default:
		}
		select {
		case <-timer.C:
			_ = conn.Close()
			return nil, errors.New("等待客户端工作连接超时")
		default:
		}
		return conn, nil
	case <-timer.C:
		return nil, errors.New("等待客户端工作连接超时")
	case <-ctl.closed:
		return nil, errors.New("客户端连接已关闭")
	case <-cancel:
		return nil, errors.New("隧道已关闭")
	}
}

// ============================================================
// 远端端口分配与管理
// ============================================================

// allowRanges 解析 allowPorts 配置，如 "2000-3000,4000,5000-6000"。
// 空字符串表示不限制；非空配置必须全部合法，否则整体拒绝。
type portRange struct{ start, end int }

func parseAllowPorts(spec string) ([]portRange, error) {
	if spec == "" {
		return nil, nil
	}
	var ranges []portRange
	for _, raw := range strings.Split(spec, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			return nil, errors.New("allowPorts 包含空端口片段")
		}
		if idx := strings.Index(part, "-"); idx >= 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(part[:idx]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(part[idx+1:]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || hi < lo {
				return nil, fmt.Errorf("allowPorts 范围 %q 非法，端口必须在 1-65535 且起始端口不大于结束端口", part)
			}
			ranges = append(ranges, portRange{lo, hi})
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("allowPorts 端口 %q 非法，端口必须在 1-65535", part)
		}
		ranges = append(ranges, portRange{p, p})
	}
	return ranges, nil
}

// portInRanges 判断端口是否在解析后的范围内；nil 表示未配置限制。
func portInRanges(port int, ranges []portRange) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if ranges == nil {
		return true
	}
	for _, r := range ranges {
		if port >= r.start && port <= r.end {
			return true
		}
	}
	return false
}

// portAllowed 判断端口是否在允许范围内。非法配置一律拒绝（fail closed）。
func (s *Server) portAllowed(port int) bool {
	ranges, err := parseAllowPorts(s.store.Get().AllowPorts)
	return err == nil && portInRanges(port, ranges)
}

// reservePort 为某客户端占用一个远端端口。port==0 时自动分配。
// network 默认为 tcp；udp 与 tcp 使用独立的端口占用空间。
func (s *Server) reservePort(runID string, port int, network ...string) (int, error) {
	protocol := "tcp"
	if len(network) > 0 {
		protocol = strings.ToLower(strings.TrimSpace(network[0]))
	}
	if protocol != "tcp" && protocol != "udp" {
		return 0, fmt.Errorf("不支持的端口传输协议 %q", protocol)
	}

	s.portMu.Lock()
	defer s.portMu.Unlock()

	cfg := s.store.Get()
	ranges, err := parseAllowPorts(cfg.AllowPorts)
	if err != nil {
		return 0, fmt.Errorf("服务端 allowPorts 配置非法，拒绝分配端口: %w", err)
	}
	if port < 0 || port > 65535 {
		return 0, fmt.Errorf("端口 %d 非法，必须在 0-65535", port)
	}
	if port > 0 {
		if !portInRanges(port, ranges) {
			return 0, fmt.Errorf("端口 %d 不在服务端允许范围 %s 内", port, cfg.AllowPorts)
		}
		key := portKey{network: protocol, port: port}
		if _, ok := s.portUsed[key]; ok {
			return 0, fmt.Errorf("%s 端口 %d 已被占用", strings.ToUpper(protocol), port)
		}
		s.portUsed[key] = runID
		return port, nil
	}

	// 自动分配：优先在 allowPorts 范围内找，否则在 10000-60000 找。
	if ranges == nil {
		ranges = []portRange{{10000, 60000}}
	}
	for _, r := range ranges {
		for p := r.start; p <= r.end; p++ {
			key := portKey{network: protocol, port: p}
			if _, used := s.portUsed[key]; used {
				continue
			}
			if !s.portAvailable(cfg.BindAddr, protocol, p) {
				continue
			}
			s.portUsed[key] = runID
			return p, nil
		}
	}
	return 0, errors.New("无可用远端端口，请检查 allowPorts 配置")
}

// portAvailable 按服务端实际绑定地址与传输协议检查端口是否可用。
func (s *Server) portAvailable(bindAddr, network string, port int) bool {
	addr := net.JoinHostPort(bindAddr, strconv.Itoa(port))
	if network == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		_ = pc.Close()
		return true
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// releasePort 释放某客户端占用的指定端口。network 默认为 tcp。
func (s *Server) releasePort(runID string, port int, network ...string) {
	if port <= 0 {
		return
	}
	protocol := "tcp"
	if len(network) > 0 {
		protocol = strings.ToLower(strings.TrimSpace(network[0]))
	}
	key := portKey{network: protocol, port: port}
	s.portMu.Lock()
	defer s.portMu.Unlock()
	if owner, ok := s.portUsed[key]; ok && owner == runID {
		delete(s.portUsed, key)
	}
}

// releaseClientPorts 释放某客户端占用的所有 TCP/UDP 端口。
func (s *Server) releaseClientPorts(runID string) {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	for key, owner := range s.portUsed {
		if owner == runID {
			delete(s.portUsed, key)
		}
	}
}

// registerVHost 登记域名路由，isHTTPS 区分 HTTP/HTTPS。
func (s *Server) registerVHost(host string, p *Proxy, isHTTPS bool) error {
	s.vhostMu.Lock()
	defer s.vhostMu.Unlock()
	if host == "" {
		return errors.New("域名为空")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	routeMap := s.vhostHTTPmap
	if isHTTPS {
		routeMap = s.vhostHTTPSmap
	}
	if _, ok := routeMap[host]; ok {
		return fmt.Errorf("域名 %s 已被占用", host)
	}
	routeMap[host] = p
	return nil
}

// unregisterVHost 注销域名路由，isHTTPS 区分 HTTP/HTTPS。
func (s *Server) unregisterVHost(host string, isHTTPS bool) {
	s.vhostMu.Lock()
	defer s.vhostMu.Unlock()
	host = strings.ToLower(strings.TrimSpace(host))
	routeMap := s.vhostHTTPmap
	if isHTTPS {
		routeMap = s.vhostHTTPSmap
	}
	delete(routeMap, host)
}

// lookupVHost 按域名查找隧道，isHTTPS 区分 HTTP/HTTPS。
func (s *Server) lookupVHost(host string, isHTTPS bool) *Proxy {
	host = strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		host = host[:idx]
	}
	s.vhostMu.RLock()
	defer s.vhostMu.RUnlock()
	routeMap := s.vhostHTTPmap
	if isHTTPS {
		routeMap = s.vhostHTTPSmap
	}
	return routeMap[host]
}

// isClosed 服务端是否已关闭。
func (s *Server) isClosed() bool {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	return s.closed
}

// Close 优雅关闭服务端。
func (s *Server) Close() {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return
	}
	s.closed = true
	s.closeMu.Unlock()

	close(s.closeCh)
	s.mcp.close()
	if s.bindListener != nil {
		_ = s.bindListener.Close()
	}
	if s.vhostHTTP != nil {
		_ = s.vhostHTTP.Close()
	}
	if s.vhostHTTPS != nil {
		_ = s.vhostHTTPS.Close()
	}
	s.ctlHub.CloseAll()
	s.reconcileWireGuardEgress(true)
	if s.wireguardNetworkSnapshot != nil {
		if err := s.wireguardNetworkSnapshot.Restore(context.Background()); err != nil {
			log.Warnf("恢复 Linux 网络配置失败: %v", err)
		}
		s.wireguardNetworkSnapshot = nil
	}
	if s.wireguardBackend != nil {
		if err := s.wireguardBackend.Close(); err != nil {
			log.Warnf("关闭 WireGuard 数据面失败: %v", err)
		}
	}
	log.Infof("服务端已关闭")
}
