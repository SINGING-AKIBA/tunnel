package server

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnel/internal/log"
	"tunnel/internal/msg"
	"tunnel/internal/util"
)

// Proxy 代表一条已建立的隧道。
type Proxy struct {
	ctl  *Control
	conf *msg.ProxyConf
	name string

	remotePort  int
	remoteAddr  string
	vhostDomain string
	isHTTPS     bool // 标识是否为 HTTPS 隧道

	listener net.Listener   // TCP
	udpConn  net.PacketConn // UDP

	// UDP 会话表：访客地址 -> 会话。放在 Proxy 上而不是 acceptUDP 的局部变量，
	// 是为了 Close 时能一并关掉，否则客户端每次重连都会泄漏一批 workConn。
	udpMu       sync.Mutex
	udpSessions map[string]*udpSession

	activeMu    sync.Mutex
	activeConns map[net.Conn]struct{}

	trafficIn  atomic.Uint64
	trafficOut atomic.Uint64
	conns      atomic.Uint64
	liveConns  atomic.Int64 // 当前在线连接数（用于并发上限）

	startTime time.Time
	closeCh   chan struct{}
	closeOnce sync.Once
}

// udpSession 一条 UDP 访客会话，对应一条工作连接。
type udpSession struct {
	workConn net.Conn
	lastUse  time.Time
}

// maxUDPSessions 单条 UDP 隧道的最大会话数。
// 会话表按访客源地址增长，公网端口上伪造源地址零成本，
// 不设上限的话几百万个源地址就能把内存撑爆。
const maxUDPSessions = 4096

// maxTCPConnsPerProxy 单条 TCP 隧道的同时在线连接数上限。
// 转发连接没有任何超时，脚本化连开几千条就能把服务端/客户端/内网服务
// 一起拖到 fd 耗尽。
const maxTCPConnsPerProxy = 2048

// forwardIdleTimeout 转发连接的空闲超时：两个方向都静默这么久就断开。
// 长连接（SSH、数据库）正常有心跳，5 分钟足够宽松。
const forwardIdleTimeout = 5 * time.Minute

// idleConn 给连接加上读空闲超时：每次 Read 前重置 deadline，
// 静默超过 timeout 即让 Read 返回错误，从而结束 io.Copy。
type idleConn struct {
	net.Conn
	timeout time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	return c.Conn.Write(p)
}

// Name 隧道名。
func (p *Proxy) Name() string { return p.name }

// Conf 隧道配置。
func (p *Proxy) Conf() *msg.ProxyConf { return p.conf }

// RemoteAddr 对外访问地址。
func (p *Proxy) RemoteAddr() string { return p.remoteAddr }

// RemotePort 对外端口（TCP/UDP）。
func (p *Proxy) RemotePort() int { return p.remotePort }

// TrafficIn 累计入站字节。
func (p *Proxy) TrafficIn() uint64 { return p.trafficIn.Load() }

// TrafficOut 累计出站字节。
func (p *Proxy) TrafficOut() uint64 { return p.trafficOut.Load() }

// ConnCount 累计连接数。
func (p *Proxy) ConnCount() uint64 { return p.conns.Load() }

// StartTime 隧道建立时间。
func (p *Proxy) StartTime() time.Time { return p.startTime }

// trackConn 将活动连接纳入隧道生命周期；隧道已关闭时拒绝登记并立即关闭连接。
func (p *Proxy) trackConn(conn net.Conn) bool {
	p.activeMu.Lock()
	defer p.activeMu.Unlock()
	select {
	case <-p.closeCh:
		_ = conn.Close()
		return false
	default:
	}
	if p.activeConns == nil {
		p.activeConns = make(map[net.Conn]struct{})
	}
	p.activeConns[conn] = struct{}{}
	return true
}

func (p *Proxy) untrackConn(conn net.Conn) {
	p.activeMu.Lock()
	delete(p.activeConns, conn)
	p.activeMu.Unlock()
}

// acceptTCP 接受远端 TCP 连接，为每条连接向客户端请求工作连接并对接。
func (p *Proxy) acceptTCP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-p.closeCh:
				return
			default:
			}
			// fd 耗尽（EMFILE）等持续错误下立即重试会 100% CPU 空转
			log.Warnf("隧道 %s accept 失败，1 秒后重试: %v", p.name, err)
			time.Sleep(time.Second)
			continue
		}
		p.conns.Add(1)
		go p.handleTCPConn(conn)
	}
}

// handleTCPConn 为单条访客连接建立到客户端内网的工作连接并双向转发。
func (p *Proxy) handleTCPConn(userConn net.Conn) {
	defer userConn.Close()
	defer guardConn("TCP 隧道 " + p.name)
	if !p.trackConn(userConn) {
		return
	}
	defer p.untrackConn(userConn)

	// 同时在线连接数上限：一条连接要占用服务端 2 个 fd、客户端 1 个 fd
	// 和内网目标一个连接，不设上限就是现成的 fd 耗尽手段。
	if p.liveConns.Add(1) > maxTCPConnsPerProxy {
		p.liveConns.Add(-1)
		log.Warnf("隧道 %s 并发连接数超过上限 %d，拒绝新连接", p.name, maxTCPConnsPerProxy)
		return
	}
	defer p.liveConns.Add(-1)

	workConn, err := p.ctl.server.GetWorkConnWithCancel(p.ctl, p.name, 15*time.Second, p.closeCh)
	if err != nil {
		log.Debugf("隧道 %s 获取工作连接失败: %v", p.name, err)
		return
	}
	defer workConn.Close()
	if !p.trackConn(workConn) {
		return
	}
	defer p.untrackConn(workConn)

	// 统计包装：userConn->workConn 记为 in，反向记为 out
	in := util.CountingWriter{Counter: &p.trafficIn}
	out := util.CountingWriter{Counter: &p.trafficOut}

	// 空闲超时包一层，避免一条不发数据的连接永久占用两侧 fd
	uc := &idleConn{Conn: userConn, timeout: forwardIdleTimeout}
	wc := &idleConn{Conn: workConn, timeout: forwardIdleTimeout}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(workConn, in), uc)
		closeWrite(workConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(userConn, out), wc)
		closeWrite(userConn)
	}()
	wg.Wait()
}

// acceptUDP 处理远端 UDP，按客户端地址维护会话并转发。
func (p *Proxy) acceptUDP(pc net.PacketConn) {
	buf := make([]byte, msg.MaxDatagramPayload+20)

	// 会话回收
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-p.closeCh:
				return
			case <-t.C:
				p.reapUDPSessions(time.Now())
			}
		}
	}()

	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-p.closeCh:
				return
			default:
			}
			return
		}
		if n > msg.MaxDatagramPayload {
			// IPv6 的普通 UDP payload 上限略高于 IPv4；超过统一协议上限时丢弃，不能截断转发。
			continue
		}
		key := remote.String()
		p.trafficIn.Add(uint64(n))

		p.udpMu.Lock()
		s, ok := p.udpSessions[key]
		if ok {
			s.lastUse = time.Now()
			p.udpMu.Unlock()
		} else {
			full := len(p.udpSessions) >= maxUDPSessions
			p.udpMu.Unlock()
			if full {
				// 超限直接丢包：伪造源地址可以无限造新会话
				continue
			}

			// GetWorkConn 必须在锁外调用：它最长等 15 秒，
			// 持锁等待会把这条隧道上所有访客（含回收协程）一起冻住。
			workConn, err := p.ctl.server.GetWorkConnWithCancel(p.ctl, p.name, 15*time.Second, p.closeCh)
			if err != nil {
				select {
				case <-p.closeCh:
					return
				default:
				}
				log.Debugf("UDP 隧道 %s 获取工作连接失败: %v", p.name, err)
				continue
			}
			ns := &udpSession{workConn: workConn, lastUse: time.Now()}
			p.udpMu.Lock()
			select {
			case <-p.closeCh:
				p.udpMu.Unlock()
				_ = workConn.Close()
				return
			default:
			}
			// 并发下可能已被别的报文抢先建好，复用已有的
			if cur, exists := p.udpSessions[key]; exists {
				ns = cur
				ns.lastUse = time.Now()
				p.udpMu.Unlock()
				_ = workConn.Close()
			} else {
				p.udpSessions[key] = ns
				p.conns.Add(1)
				p.udpMu.Unlock()
				// 工作连接 -> 访客
				go func(key string, s *udpSession, remote net.Addr) {
					defer p.removeUDPSession(key, s)
					for {
						packet, err := msg.ReadDatagram(s.workConn)
						if err != nil {
							return
						}
						// 双向任一方向有数据都刷新空闲时间；若会话已被回收则丢弃迟到响应。
						if !p.touchUDPSession(key, s, time.Now()) {
							return
						}
						if _, err := pc.WriteTo(packet, remote); err != nil {
							return
						}
						p.trafficOut.Add(uint64(len(packet)))
					}
				}(key, ns, remote)
			}
			s = ns
		}

		if err := msg.WriteDatagram(s.workConn, buf[:n]); err != nil {
			p.removeUDPSession(key, s)
		}
	}
}

// touchUDPSession 仅在会话仍是当前映射项时刷新活动时间。
func (p *Proxy) touchUDPSession(key string, session *udpSession, now time.Time) bool {
	p.udpMu.Lock()
	defer p.udpMu.Unlock()
	if p.udpSessions[key] != session {
		return false
	}
	session.lastUse = now
	return true
}

// removeUDPSession 仅移除当前映射项，并关闭对应工作连接。
func (p *Proxy) removeUDPSession(key string, session *udpSession) {
	p.udpMu.Lock()
	if p.udpSessions[key] == session {
		delete(p.udpSessions, key)
	}
	p.udpMu.Unlock()
	_ = session.workConn.Close()
}

// reapUDPSessions 回收空闲超过 3 分钟的 UDP 访客会话，返回回收数量。
func (p *Proxy) reapUDPSessions(now time.Time) int {
	p.udpMu.Lock()
	defer p.udpMu.Unlock()
	reaped := 0
	for key, session := range p.udpSessions {
		if now.Sub(session.lastUse) > 3*time.Minute {
			_ = session.workConn.Close()
			delete(p.udpSessions, key)
			reaped++
		}
	}
	return reaped
}

// HandleHTTP 处理通过域名路由进来的 HTTP 请求。
// 它会读取访客请求头（已在 vhost 层读过），建立工作连接并整体转发。
func (p *Proxy) HandleHTTP(userConn net.Conn, firstBytes []byte) {
	defer userConn.Close()
	defer guardConn("HTTP 隧道 " + p.name)
	if !p.trackConn(userConn) {
		return
	}
	defer p.untrackConn(userConn)
	if p.liveConns.Add(1) > maxTCPConnsPerProxy {
		p.liveConns.Add(-1)
		if !p.isHTTPS {
			_ = writeHTTPError(userConn, http.StatusServiceUnavailable, "隧道连接数已达上限")
		}
		return
	}
	defer p.liveConns.Add(-1)
	p.conns.Add(1)

	workConn, err := p.ctl.server.GetWorkConnWithCancel(p.ctl, p.name, 15*time.Second, p.closeCh)
	if err != nil {
		log.Debugf("HTTP 隧道 %s 获取工作连接失败: %v", p.name, err)
		if !p.isHTTPS {
			_ = writeHTTPError(userConn, http.StatusBadGateway, "隧道后端不可用")
		}
		return
	}
	defer workConn.Close()
	if !p.trackConn(workConn) {
		return
	}
	defer p.untrackConn(workConn)

	// 把已读取的首包数据先写给后端
	if len(firstBytes) > 0 {
		if _, err := workConn.Write(firstBytes); err != nil {
			return
		}
		p.trafficIn.Add(uint64(len(firstBytes)))
	}

	in := util.CountingWriter{Counter: &p.trafficIn}
	out := util.CountingWriter{Counter: &p.trafficOut}

	userIdle := &idleConn{Conn: userConn, timeout: forwardIdleTimeout}
	workIdle := &idleConn{Conn: workConn, timeout: forwardIdleTimeout}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(workIdle, in), userIdle)
		closeWrite(workConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(userIdle, out), workIdle)
		closeWrite(userConn)
	}()
	wg.Wait()
}

// Close 关闭隧道，释放端口/域名。
func (p *Proxy) Close() {
	p.closeOnce.Do(func() {
		close(p.closeCh)
		if p.listener != nil {
			_ = p.listener.Close()
		}
		if p.udpConn != nil {
			_ = p.udpConn.Close()
		}
		// 关闭所有活动 TCP/HTTP 访客连接与工作连接，唤醒阻塞中的转发协程。
		p.activeMu.Lock()
		for conn := range p.activeConns {
			_ = conn.Close()
			delete(p.activeConns, conn)
		}
		p.activeMu.Unlock()

		// 关掉全部 UDP 会话的工作连接。回收协程随 closeCh 立刻退出，
		// 不在这里关的话这些 workConn 再没人管，客户端每次重连都泄漏一批。
		p.udpMu.Lock()
		for k, s := range p.udpSessions {
			_ = s.workConn.Close()
			delete(p.udpSessions, k)
		}
		p.udpMu.Unlock()
		if p.vhostDomain != "" {
			p.ctl.server.unregisterVHost(p.vhostDomain, p.isHTTPS)
		}
		if p.remotePort > 0 {
			network := "tcp"
			if p.conf != nil && strings.EqualFold(p.conf.Type, "udp") {
				network = "udp"
			}
			p.ctl.server.releasePort(p.ctl.runID, p.remotePort, network)
		}
	})
}

// ============================================================
// HTTP vhost 接入
// ============================================================

const maxVHostHandshakes = 1024

// acceptVHostHTTP 接受 HTTP 访客连接，peek Host 头后路由到对应隧道。
func (s *Server) acceptVHostHTTP(ln net.Listener) {
	sem := make(chan struct{}, maxVHostHandshakes)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosed() {
				return
			}
			// 持续错误（典型是 fd 耗尽 EMFILE）下立即重试会 100% CPU 空转
			log.Warnf("HTTP 域名路由 accept 失败，1 秒后重试: %v", err)
			time.Sleep(time.Second)
			continue
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				s.handleVHostHTTP(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

// acceptVHostHTTPS 接受 HTTPS 访客连接，peek TLS ClientHello 中的 SNI 后路由到对应隧道。
func (s *Server) acceptVHostHTTPS(ln net.Listener) {
	sem := make(chan struct{}, maxVHostHandshakes)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosed() {
				return
			}
			log.Warnf("HTTPS 域名路由 accept 失败，1 秒后重试: %v", err)
			time.Sleep(time.Second)
			continue
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				s.handleVHostHTTPS(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

// handleVHostHTTP 读取请求行与头部以确定 Host，再交给对应隧道。
func (s *Server) handleVHostHTTP(conn net.Conn) {
	defer func() {
		guardConn("HTTP 域名路由")
		_ = conn.Close()
	}()

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	peeked, err := readHTTPHeader(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || len(peeked) == 0 {
		return
	}

	host := extractHost(peeked)
	proxy := s.lookupVHost(host, false)
	if proxy == nil {
		_ = writeHTTPError(conn, http.StatusNotFound, "未找到匹配的域名路由: "+host)
		return
	}

	// peek 时可能多读了 HTTP 头之后的字节，用 bufferedConn 先排空缓冲再透传
	bc := &bufferedConn{Conn: conn, r: br}
	proxy.HandleHTTP(bc, peeked)
}

// handleVHostHTTPS 读取 TLS ClientHello 中的 SNI 字段，再交给对应隧道透传。
func (s *Server) handleVHostHTTPS(conn net.Conn) {
	defer func() {
		guardConn("HTTPS 域名路由")
		_ = conn.Close()
	}()

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	peeked, err := readTLSClientHello(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || len(peeked) == 0 {
		return
	}

	sni := extractSNI(peeked)
	if sni == "" {
		return
	}

	proxy := s.lookupVHost(sni, true)
	if proxy == nil {
		return
	}

	// TLS 数据原样透传，不解密
	bc := &bufferedConn{Conn: conn, r: br}
	proxy.HandleHTTP(bc, peeked)
}

// bufferedConn 在原始连接之上叠加一个 bufio.Reader，
// Read 时优先消费缓冲中已读取的字节，避免丢失 peek 多读的数据。
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// CloseWrite 把半关闭透传给底层连接。
//
// 必须显式转发：bufferedConn 嵌的是 net.Conn 接口而非 *net.TCPConn，
// 底层 TCPConn 的 CloseWrite 不会被提升到本类型上，于是 closeWrite() 里的
// 类型断言全部落空、静默退化成空操作。后果是 HTTP/HTTPS 域名路由上
// 内网服务关闭连接后，访客永远收不到响应结束信号 —— 表现为访问一直挂起。
func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// readHTTPHeader 从 br 读取直到空行（HTTP 头结束），返回读取到的原始字节。
const maxHTTPHeaderBytes = 64 * 1024

func readHTTPHeader(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	lineBytes := 0
	lastByte := byte(0)
	for {
		// ReadSlice 使用 bufio.Reader 固定大小的内部缓冲，逐段检查总长度，
		// 避免 ReadBytes 在遇到换行前无限扩容。
		fragment, err := br.ReadSlice('\n')
		if len(buf)+len(fragment) > maxHTTPHeaderBytes {
			return nil, fmt.Errorf("HTTP 请求头超过 %d 字节", maxHTTPHeaderBytes)
		}
		buf = append(buf, fragment...)
		for _, b := range fragment {
			if b == '\n' {
				// ReadSlice 可能把一行的正文和 CRLF 拆成两个片段。
				// 只有整行确实为空时才结束请求头，不能只检查当前片段。
				if lineBytes == 0 || (lineBytes == 1 && lastByte == '\r') {
					return buf, nil
				}
				lineBytes = 0
				lastByte = 0
				continue
			}
			lineBytes++
			lastByte = b
		}
		if err != nil && err != bufio.ErrBufferFull {
			return nil, err
		}
		if err == bufio.ErrBufferFull {
			continue
		}
	}
}

// extractHost 从原始 HTTP 头中提取 Host 字段。
func extractHost(raw []byte) string {
	lines := strings.Split(string(raw), "\n")
	for _, l := range lines[1:] {
		l = strings.TrimRight(l, "\r")
		if idx := strings.Index(l, ":"); idx > 0 {
			key := strings.ToLower(strings.TrimSpace(l[:idx]))
			if key == "host" {
				return strings.ToLower(strings.TrimSpace(l[idx+1:]))
			}
		}
	}
	return ""
}

// writeHTTPError 向连接写一个简单的 HTTP 错误响应。
func writeHTTPError(conn net.Conn, code int, text string) error {
	body := text
	resp := "HTTP/1.1 " + strconv.Itoa(code) + " " + http.StatusText(code) + "\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
		"Connection: close\r\n\r\n" + body
	_, err := conn.Write([]byte(resp))
	return err
}

func closeWrite(c io.Closer) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	type cw interface{ CloseWrite() error }
	if w, ok := c.(cw); ok {
		_ = w.CloseWrite()
	}
}

// readTLSClientHello 读取 TLS ClientHello 记录，返回完整的 TLS 记录字节。
// TLS 记录格式：1字节类型 + 2字节版本 + 2字节长度 + 数据
func readTLSClientHello(br *bufio.Reader) ([]byte, error) {
	// 读取 TLS 记录头（5字节）
	header := make([]byte, 5)
	if _, err := io.ReadFull(br, header); err != nil {
		return nil, err
	}

	// 检查是否为 Handshake 类型（0x16）
	if header[0] != 0x16 {
		return nil, fmt.Errorf("not a TLS handshake record: %02x", header[0])
	}

	// 读取记录长度
	length := int(header[3])<<8 | int(header[4])
	if length < 1 || length > 64*1024 {
		return nil, fmt.Errorf("invalid TLS record length: %d", length)
	}

	// 读取完整记录
	record := make([]byte, 5+length)
	copy(record[:5], header)
	if _, err := io.ReadFull(br, record[5:]); err != nil {
		return nil, err
	}

	return record, nil
}

// extractSNI 从 TLS ClientHello 记录中提取 SNI（Server Name Indication）字段。
// ClientHello 格式：1字节类型(0x01) + 3字节长度 + 2字节版本 + 32字节随机数 + ...
func extractSNI(raw []byte) string {
	// 跳过 TLS 记录头（5字节）
	if len(raw) < 5 {
		return ""
	}
	data := raw[5:]

	// 检查是否为 ClientHello（0x01）
	if len(data) < 1 || data[0] != 0x01 {
		return ""
	}

	// 跳过 Handshake 头（4字节）+ 版本（2字节）+ 随机数（32字节）
	offset := 1 + 3 + 2 + 32
	if len(data) < offset {
		return ""
	}

	// 跳过 Session ID
	if offset >= len(data) {
		return ""
	}
	sessionIDLen := int(data[offset])
	offset += 1 + sessionIDLen
	if offset >= len(data) {
		return ""
	}

	// 跳过 Cipher Suites
	if offset+2 > len(data) {
		return ""
	}
	cipherSuitesLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2 + cipherSuitesLen
	if offset >= len(data) {
		return ""
	}

	// 跳过 Compression Methods
	if offset >= len(data) {
		return ""
	}
	compressionLen := int(data[offset])
	offset += 1 + compressionLen
	if offset >= len(data) {
		return ""
	}

	// 读取 Extensions 长度
	if offset+2 > len(data) {
		return ""
	}
	extensionsLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2

	// 声明长度必须落在记录内：否则下面的 data[offset] 会越界 panic，
	// 而这是无认证的公网入口，一条畸形 TLS 记录就能打死整个进程。
	if extensionsLen > len(data)-offset {
		return ""
	}

	// 遍历扩展
	end := offset + extensionsLen
	for offset+4 <= end {
		extType := int(data[offset])<<8 | int(data[offset+1])
		extLen := int(data[offset+2])<<8 | int(data[offset+3])
		offset += 4
		// 每个扩展必须严格落在声明的扩展列表内，SNI 名称也只能从该扩展
		// 自己的数据区域读取，不能越界借用后续扩展伪造主机名。
		if extLen > end-offset {
			return ""
		}
		extEnd := offset + extLen

		if extType == 0x0000 { // SNI 扩展
			if offset+2 > extEnd {
				return ""
			}
			sniListLen := int(data[offset])<<8 | int(data[offset+1])
			if offset+2+sniListLen > extEnd {
				return ""
			}

			// 遍历 SNI 列表
			sniOffset := offset + 2
			sniEnd := offset + 2 + sniListLen
			for sniOffset+3 <= sniEnd {
				nameType := data[sniOffset]
				nameLen := int(data[sniOffset+1])<<8 | int(data[sniOffset+2])
				sniOffset += 3

				if sniOffset+nameLen > sniEnd {
					return ""
				}

				if nameType == 0x00 { // hostname
					return string(data[sniOffset : sniOffset+nameLen])
				}
				sniOffset += nameLen
			}
		}
		offset += extLen
	}

	return ""
}
