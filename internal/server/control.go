package server

import (
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnel/internal/log"
	"tunnel/internal/msg"
	"tunnel/internal/util"
)

// Control 代表一个已登录客户端的控制连接。
type Control struct {
	server  *Server
	runID   string
	conn    net.Conn
	info    *msg.Message // 登录信息（hostname/os/arch/version）

	loginTime time.Time
	lastPong  atomic.Int64

	proxyMu sync.RWMutex
	proxies map[string]*Proxy // proxyName -> proxy

	writeMu sync.Mutex // 串行化控制连接写入
	closed  chan struct{}
	closeOnce sync.Once
}

func newControl(s *Server, runID string, conn net.Conn, login *msg.Message) *Control {
	return &Control{
		server:    s,
		runID:     runID,
		conn:      conn,
		info:      login,
		loginTime: time.Now(),
		proxies:   make(map[string]*Proxy),
		closed:    make(chan struct{}),
	}
}

// fingerprint 客户端唯一指纹，用于重复登录检测。
//
// 组成：主机名 + 来源 IP + 进程实例 ID。
// 必须包含实例 ID —— 否则同一台机器上运行的多个客户端进程指纹完全相同，
// 后登录者会把先登录者踢下线，进而引发互踢循环。
// 旧版本客户端不上报实例 ID 时，指纹退化为「主机名@IP」，保持向后兼容。
func (c *Control) fingerprint() string {
	host, _, _ := net.SplitHostPort(c.conn.RemoteAddr().String())
	if c.info.InstanceID != "" {
		return c.info.Hostname + "@" + host + "#" + c.info.InstanceID
	}
	return c.info.Hostname + "@" + host
}

// RemoteAddr 客户端公网地址。
func (c *Control) RemoteAddr() string { return c.conn.RemoteAddr().String() }

// ClientIP 客户端公网 IP（不含端口）。
func (c *Control) ClientIP() string {
	host, _, err := net.SplitHostPort(c.conn.RemoteAddr().String())
	if err != nil {
		return c.conn.RemoteAddr().String()
	}
	return host
}

// Run 启动控制连接读取循环与心跳，阻塞直到断开。
func (c *Control) Run() {
	defer c.Close()

	go c.heartbeat()

	for {
		m, err := msg.ReadMsg(c.conn)
		if err != nil {
			log.Infof("客户端 %s 控制连接断开: %v", c.runID, err)
			return
		}
		if err := c.handleMsg(m); err != nil {
			log.Warnf("处理客户端 %s 消息失败: %v", c.runID, err)
		}
	}
}

// heartbeat 定期发送 ping，超时未收到 pong 则判定断线。
func (c *Control) heartbeat() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	c.lastPong.Store(time.Now().Unix())

	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
			last := time.Unix(c.lastPong.Load(), 0)
			if time.Since(last) > 90*time.Second {
				log.Warnf("客户端 %s 心跳超时，关闭连接", c.runID)
				c.Close()
				return
			}
			if err := c.SendMsg(&msg.Message{Type: msg.TypePing}); err != nil {
				c.Close()
				return
			}
		}
	}
}

// handleMsg 处理客户端发来的控制消息。
func (c *Control) handleMsg(m *msg.Message) error {
	switch m.Type {
	case msg.TypeNewProxy:
		return c.handleNewProxy(m)
	case msg.TypeCloseProxy:
		c.closeProxy(m.ProxyName)
		return nil
	case msg.TypePong:
		c.lastPong.Store(time.Now().Unix())
		return nil
	case msg.TypeLog:
		log.Debugf("[client:%s] %s", c.runID, m.Content)
		return nil
	default:
		return fmt.Errorf("未知消息类型 %q", m.Type)
	}
}

// handleNewProxy 处理客户端上报的隧道列表，逐条建立。
func (c *Control) handleNewProxy(m *msg.Message) error {
	cfg := c.server.Config()
	if cfg.MaxPortsPerClient > 0 && len(m.Proxies) > cfg.MaxPortsPerClient {
		return c.SendMsg(&msg.Message{
			Type:  msg.TypeNewProxyResp,
			Error: fmt.Sprintf("超过单客户端最大隧道数限制 %d", cfg.MaxPortsPerClient),
		})
	}

	for _, pc := range m.Proxies {
		if pc == nil || !pc.Enabled {
			continue
		}
		if err := c.addProxy(pc); err != nil {
			log.Warnf("客户端 %s 建立隧道 %s 失败: %v", c.runID, pc.Name, err)
			_ = c.SendMsg(&msg.Message{Type: msg.TypeNewProxyResp, ProxyName: pc.Name, Error: err.Error()})
			continue
		}
		_ = c.SendMsg(&msg.Message{Type: msg.TypeNewProxyResp, ProxyName: pc.Name})
	}
	return nil
}

// addProxy 建立一条隧道（TCP/UDP 监听远端端口，或 HTTP 注册域名路由）。
func (c *Control) addProxy(pc *msg.ProxyConf) error {
	name := pc.Name
	if name == "" {
		name = fmt.Sprintf("%s-%s", c.info.Hostname, pc.Type)
	}

	c.proxyMu.Lock()
	if _, exists := c.proxies[name]; exists {
		c.proxyMu.Unlock()
		return fmt.Errorf("隧道名 %s 已存在", name)
	}
	c.proxyMu.Unlock()

	p := &Proxy{
		ctl:         c,
		conf:        pc,
		name:        name,
		startTime:   time.Now(),
		closeCh:     make(chan struct{}),
		udpSessions: make(map[string]*udpSession),
	}

	switch strings.ToLower(pc.Type) {
	case "tcp":
		port, err := c.server.reservePort(c.runID, pc.RemotePort)
		if err != nil {
			return err
		}
		addr := net.JoinHostPort(c.server.Config().BindAddr, strconv.Itoa(port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			c.server.releasePort(c.runID, port)
			return fmt.Errorf("监听远端端口 %d 失败: %w", port, err)
		}
		p.remotePort = port
		p.listener = ln
		p.remoteAddr = fmt.Sprintf("%s:%d", c.server.publicHost(), port)
		go p.acceptTCP(ln)

	case "udp":
		port, err := c.server.reservePort(c.runID, pc.RemotePort)
		if err != nil {
			return err
		}
		addr := net.JoinHostPort(c.server.Config().BindAddr, strconv.Itoa(port))
		pc2, err := net.ListenPacket("udp", addr)
		if err != nil {
			c.server.releasePort(c.runID, port)
			return fmt.Errorf("监听 UDP 端口 %d 失败: %w", port, err)
		}
		p.remotePort = port
		p.udpConn = pc2
		p.remoteAddr = fmt.Sprintf("udp://%s:%d", c.server.publicHost(), port)
		go p.acceptUDP(pc2)

	case "http", "https":
		host := pc.CustomDomain
		root := c.server.Config().SubDomainHost
		if host != "" {
			// customDomain 必须落在服务端自己的域名之下。
			// 否则任意客户端都能抢注别人的域名：注册表只查重，
			// 先到先得，抢到之后该域名的访客流量全部透到攻击者内网。
			if root == "" {
				return fmt.Errorf("服务端未配置 subDomainHost，不接受 customDomain")
			}
			if host != root && !strings.HasSuffix(host, "."+root) {
				return fmt.Errorf("customDomain %s 必须属于 %s", host, root)
			}
		} else if pc.SubDomain != "" {
			if root == "" {
				return fmt.Errorf("服务端未配置 subDomainHost，无法使用子域名")
			}
			host = pc.SubDomain + "." + root
		}
		if host == "" {
			return fmt.Errorf("http(s) 隧道需要 customDomain 或 subDomain")
		}
		host = strings.ToLower(strings.TrimSpace(host))
		isHTTPS := pc.Type == "https"
		if err := c.server.registerVHost(host, p, isHTTPS); err != nil {
			return err
		}
		p.vhostDomain = host
		p.remoteAddr = host
		p.isHTTPS = isHTTPS
		// 检查对应的监听器是否已启动
		if isHTTPS && c.server.vhostHTTPS == nil {
			c.server.unregisterVHost(host, isHTTPS)
			return fmt.Errorf("服务端未启用 HTTPS vhost 监听（:443）")
		}
		if !isHTTPS && c.server.vhostHTTP == nil {
			c.server.unregisterVHost(host, isHTTPS)
			return fmt.Errorf("服务端未启用 HTTP vhost 监听（:80）")
		}

	default:
		return fmt.Errorf("不支持的隧道类型 %q", pc.Type)
	}

	c.proxyMu.Lock()
	c.proxies[name] = p
	c.proxyMu.Unlock()

	log.Infof("客户端 %s 建立隧道: %s(%s) %s -> %s:%d",
		c.runID, name, pc.Type, p.remoteAddr, pc.LocalIP, pc.LocalPort)
	return nil
}

// closeProxy 关闭并移除一条隧道。
func (c *Control) closeProxy(name string) {
	c.proxyMu.Lock()
	p, ok := c.proxies[name]
	if ok {
		delete(c.proxies, name)
	}
	c.proxyMu.Unlock()
	if ok {
		p.Close()
		log.Infof("客户端 %s 关闭隧道 %s", c.runID, name)
	}
}

// Proxies 返回该客户端所有隧道快照。
func (c *Control) Proxies() []*Proxy {
	c.proxyMu.RLock()
	defer c.proxyMu.RUnlock()
	list := make([]*Proxy, 0, len(c.proxies))
	for _, p := range c.proxies {
		list = append(list, p)
	}
	return list
}

// ProxyCount 隧道数量。
func (c *Control) ProxyCount() int {
	c.proxyMu.RLock()
	defer c.proxyMu.RUnlock()
	return len(c.proxies)
}

// SendMsg 线程安全地向控制连接写消息。
func (c *Control) SendMsg(m *msg.Message) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	select {
	case <-c.closed:
		return fmt.Errorf("control closed")
	default:
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := msg.WriteMsg(c.conn, m)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

// Close 关闭控制连接及其所有隧道。
func (c *Control) Close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.conn.Close()

		c.proxyMu.Lock()
		proxies := make([]*Proxy, 0, len(c.proxies))
		for _, p := range c.proxies {
			proxies = append(proxies, p)
		}
		c.proxies = make(map[string]*Proxy)
		c.proxyMu.Unlock()

		for _, p := range proxies {
			p.Close()
		}
		c.server.releaseClientPorts(c.runID)
		c.server.ctlHub.Unregister(c)
	})
}

// Info 返回面板展示用的客户端信息。
func (c *Control) Info() ClientInfo {
	hostname := c.info.Hostname
	if hostname == "" {
		hostname = "(unknown)"
	}
	var totalIn, totalOut uint64
	var totalConn uint64
	for _, p := range c.Proxies() {
		totalIn += p.TrafficIn()
		totalOut += p.TrafficOut()
		totalConn += p.ConnCount()
	}
	return ClientInfo{
		RunID:     c.runID,
		Hostname:  hostname,
		OS:        c.info.OS,
		Arch:      c.info.Arch,
		Version:   c.info.Version,
		IP:        c.ClientIP(),
		Addr:      c.RemoteAddr(),
		LoginTime: c.loginTime,
		OnlineDur: util.FormatDuration(time.Since(c.loginTime)),
		Proxies:   c.ProxyCount(),
		TrafficIn: totalIn,
		TrafficOut: totalOut,
		Conns:     totalConn,
	}
}

// ClientInfo 面板展示用客户端信息。
type ClientInfo struct {
	RunID      string    `json:"runId"`
	Hostname   string    `json:"hostname"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	Version    string    `json:"version"`
	IP         string    `json:"ip"`
	Addr       string    `json:"addr"`
	LoginTime  time.Time `json:"loginTime"`
	OnlineDur  string    `json:"onlineDur"`
	Proxies    int       `json:"proxies"`
	TrafficIn  uint64    `json:"trafficIn"`
	TrafficOut uint64    `json:"trafficOut"`
	Conns      uint64    `json:"conns"`
}

// publicHost 用于拼接对外展示的访问地址。
func (s *Server) publicHost() string {
	cfg := s.store.Get()
	if cfg.SubDomainHost != "" {
		// 有配置根域时，IP 仍用 bindAddr 推导
	}
	if cfg.BindAddr == "0.0.0.0" || cfg.BindAddr == "" || cfg.BindAddr == "::" {
		if ip := firstNonLoopbackIP(); ip != "" {
			return ip
		}
		return "127.0.0.1"
	}
	return cfg.BindAddr
}

// firstNonLoopbackIP 返回本机第一个非环回 IPv4 地址。
func firstNonLoopbackIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
			return ipnet.IP.String()
		}
	}
	return ""
}

// 确保引用 runtime 以记录架构信息（供日志/面板）
var _ = runtime.GOARCH
var _ = strconv.Itoa
