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

	trafficIn  atomic.Uint64
	trafficOut atomic.Uint64
	conns      atomic.Uint64

	startTime time.Time
	closeCh   chan struct{}
	closeOnce sync.Once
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
			var ne net.Error
			if isTemporary(ne, err) {
				continue
			}
			log.Debugf("隧道 %s accept 结束: %v", p.name, err)
			return
		}
		p.conns.Add(1)
		go p.handleTCPConn(conn)
	}
}

// handleTCPConn 为单条访客连接建立到客户端内网的工作连接并双向转发。
func (p *Proxy) handleTCPConn(userConn net.Conn) {
	defer userConn.Close()

	workConn, err := p.ctl.server.GetWorkConn(p.ctl, p.name, 15*time.Second)
	if err != nil {
		log.Debugf("隧道 %s 获取工作连接失败: %v", p.name, err)
		return
	}
	defer workConn.Close()

	// 统计包装：userConn->workConn 记为 in，反向记为 out
	in := util.CountingWriter{Counter: &p.trafficIn}
	out := util.CountingWriter{Counter: &p.trafficOut}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(workConn, in), userConn)
		closeWrite(workConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(userConn, out), workConn)
		closeWrite(userConn)
	}()
	wg.Wait()
}

// acceptUDP 处理远端 UDP，按客户端地址维护会话并转发。
func (p *Proxy) acceptUDP(pc net.PacketConn) {
	buf := make([]byte, 64*1024)
	type session struct {
		workConn net.Conn
		lastUse  time.Time
	}
	var mu sync.Mutex
	sessions := make(map[string]*session)

	// 会话回收
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-p.closeCh:
				return
			case <-t.C:
				mu.Lock()
				now := time.Now()
				for k, s := range sessions {
					if now.Sub(s.lastUse) > 3*time.Minute {
						_ = s.workConn.Close()
						delete(sessions, k)
					}
				}
				mu.Unlock()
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
		if n == 0 {
			continue
		}
		key := remote.String()
		p.trafficIn.Add(uint64(n))

		mu.Lock()
		s, ok := sessions[key]
		if !ok {
			workConn, err := p.ctl.server.GetWorkConn(p.ctl, p.name, 15*time.Second)
			if err != nil {
				mu.Unlock()
				log.Debugf("UDP 隧道 %s 获取工作连接失败: %v", p.name, err)
				continue
			}
			p.conns.Add(1)
			s = &session{workConn: workConn, lastUse: time.Now()}
			sessions[key] = s
			// 工作连接 -> 访客
			go func(s *session, remote net.Addr) {
				b := make([]byte, 64*1024)
				for {
					m, err := s.workConn.Read(b)
					if m > 0 {
						p.trafficOut.Add(uint64(m))
						_, _ = pc.WriteTo(b[:m], remote)
					}
					if err != nil {
						return
					}
				}
			}(s, remote)
		}
		s.lastUse = time.Now()
		workConn := s.workConn
		mu.Unlock()

		_, _ = workConn.Write(buf[:n])
	}
}

// HandleHTTP 处理通过域名路由进来的 HTTP 请求。
// 它会读取访客请求头（已在 vhost 层读过），建立工作连接并整体转发。
func (p *Proxy) HandleHTTP(userConn net.Conn, firstBytes []byte) {
	defer userConn.Close()
	p.conns.Add(1)

	workConn, err := p.ctl.server.GetWorkConn(p.ctl, p.name, 15*time.Second)
	if err != nil {
		log.Debugf("HTTP 隧道 %s 获取工作连接失败: %v", p.name, err)
		_ = writeHTTPError(userConn, http.StatusBadGateway, "隧道后端不可用")
		return
	}
	defer workConn.Close()

	// 把已读取的首包数据先写给后端
	if len(firstBytes) > 0 {
		if _, err := workConn.Write(firstBytes); err != nil {
			return
		}
		p.trafficIn.Add(uint64(len(firstBytes)))
	}

	in := util.CountingWriter{Counter: &p.trafficIn}
	out := util.CountingWriter{Counter: &p.trafficOut}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(workConn, in), userConn)
		closeWrite(workConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(userConn, out), workConn)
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
		if p.vhostDomain != "" {
			p.ctl.server.unregisterVHost(p.vhostDomain, p.isHTTPS)
		}
		if p.remotePort > 0 {
			p.ctl.server.releasePort(p.ctl.runID, p.remotePort)
		}
	})
}

// ============================================================
// HTTP vhost 接入
// ============================================================

// acceptVHostHTTP 接受 HTTP 访客连接，peek Host 头后路由到对应隧道。
func (s *Server) acceptVHostHTTP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosed() {
				return
			}
			continue
		}
		go s.handleVHostHTTP(conn)
	}
}

// acceptVHostHTTPS 接受 HTTPS 访客连接，peek TLS ClientHello 中的 SNI 后路由到对应隧道。
func (s *Server) acceptVHostHTTPS(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosed() {
				return
			}
			continue
		}
		go s.handleVHostHTTPS(conn)
	}
}

// handleVHostHTTP 读取请求行与头部以确定 Host，再交给对应隧道。
func (s *Server) handleVHostHTTP(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	peeked, err := readHTTPHeader(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || len(peeked) == 0 {
		_ = conn.Close()
		return
	}

	host := extractHost(peeked)
	proxy := s.lookupVHost(host, false)
	if proxy == nil {
		_ = writeHTTPError(conn, http.StatusNotFound, "未找到匹配的域名路由: "+host)
		_ = conn.Close()
		return
	}

	// peek 时可能多读了 HTTP 头之后的字节，用 bufferedConn 先排空缓冲再透传
	bc := &bufferedConn{Conn: conn, r: br}
	proxy.HandleHTTP(bc, peeked)
}

// handleVHostHTTPS 读取 TLS ClientHello 中的 SNI 字段，再交给对应隧道透传。
func (s *Server) handleVHostHTTPS(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	peeked, err := readTLSClientHello(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || len(peeked) == 0 {
		_ = conn.Close()
		return
	}

	sni := extractSNI(peeked)
	if sni == "" {
		_ = conn.Close()
		return
	}

	proxy := s.lookupVHost(sni, true)
	if proxy == nil {
		_ = conn.Close()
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

// readHTTPHeader 从 br 读取直到空行（HTTP 头结束），返回读取到的原始字节。
func readHTTPHeader(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		line, err := br.ReadBytes('\n')
		buf = append(buf, line...)
		if err != nil {
			return buf, err
		}
		trimmed := strings.TrimRight(string(line), "\r\n")
		if trimmed == "" {
			return buf, nil
		}
		if len(buf) > 64*1024 {
			return buf, io.ErrUnexpectedEOF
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

// isTemporary 判断网络错误是否可重试。
func isTemporary(ne net.Error, err error) bool {
	if ne != nil && ne.Temporary() {
		return true
	}
	return false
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

	// 遍历扩展
	end := offset + extensionsLen
	for offset+4 <= end {
		extType := int(data[offset])<<8 | int(data[offset+1])
		extLen := int(data[offset+2])<<8 | int(data[offset+3])
		offset += 4

		if extType == 0x0000 { // SNI 扩展
			if offset+2 > end {
				return ""
			}
			sniListLen := int(data[offset])<<8 | int(data[offset+1])
			if offset+2+sniListLen > end {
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
