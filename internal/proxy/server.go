// Package proxy implements the explicit local application proxy entry points.
package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrAuthRequired = errors.New("proxy authentication required")
	ErrUnsupported  = errors.New("proxy request is unsupported")
)

type Credentials struct {
	Username string
	Password string
}

type Config struct {
	ListenAddr     string
	DialContext    func(context.Context, string, string) (net.Conn, error)
	Credentials    *Credentials
	DialTimeout    time.Duration
	IdleTimeout    time.Duration
	MaxConnections int
}

type Server struct {
	cfg Config
	sem chan struct{}
}

func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return nil, errors.New("proxy listen address is required")
	}
	if cfg.DialContext == nil {
		cfg.DialContext = (&net.Dialer{}).DialContext
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.MaxConnections < 0 {
		return nil, errors.New("proxy max connections cannot be negative")
	}
	var sem chan struct{}
	if cfg.MaxConnections > 0 {
		sem = make(chan struct{}, cfg.MaxConnections)
	}
	return &Server{cfg: cfg, sem: sem}, nil
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	// 先撤销监听和已接入的会话，再让上层释放 VPN 网卡和路由。
	ctx, cancel := context.WithCancel(ctx)
	var sessions sync.WaitGroup
	defer sessions.Wait()
	defer cancel()
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if s.sem != nil {
			select {
			case s.sem <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}
		}
		sessions.Go(func() {
			defer func() {
				if s.sem != nil {
					<-s.sem
				}
			}()
			s.handleConn(ctx, conn)
		})
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(s.cfg.IdleTimeout))
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		s.handleSOCKS5(ctx, conn, br)
		return
	}
	s.handleHTTP(ctx, conn, br)
}

func (s *Server) authenticated(header string) bool {
	if s.cfg.Credentials == nil {
		return true
	}
	const prefix = "Basic "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(header, prefix)))
	if err != nil {
		return false
	}
	return string(decoded) == s.cfg.Credentials.Username+":"+s.cfg.Credentials.Password
}

func (s *Server) handleSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	version, err := br.ReadByte()
	if err != nil || version != 5 {
		return
	}
	nmethods, err := br.ReadByte()
	if err != nil || nmethods == 0 {
		return
	}
	methods := make([]byte, int(nmethods))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	method := byte(0x00)
	if s.cfg.Credentials != nil {
		method = 0x02
		if !containsByte(methods, method) {
			_, _ = conn.Write([]byte{5, 0xff})
			return
		}
	} else if !containsByte(methods, method) {
		_, _ = conn.Write([]byte{5, 0xff})
		return
	}
	if _, err := conn.Write([]byte{5, method}); err != nil {
		return
	}
	if method == 0x02 && !s.socksAuth(conn, br) {
		return
	}
	target, err := readSOCKS5Target(br)
	if err != nil {
		writeSOCKS5Reply(conn, 0x08)
		return
	}
	if target.Command != 0x01 {
		writeSOCKS5Reply(conn, 0x07)
		return
	}
	upstream, err := s.dial(ctx, target.Address)
	if err != nil {
		writeSOCKS5Reply(conn, 0x05)
		return
	}
	defer upstream.Close()
	if err := writeSOCKS5Reply(conn, 0x00); err != nil {
		return
	}
	proxyCopy(ctx, conn, br, upstream, s.cfg.IdleTimeout)
}

func (s *Server) socksAuth(conn net.Conn, br *bufio.Reader) bool {
	version, err := br.ReadByte()
	if err != nil || version != 1 {
		return false
	}
	userLen, err := br.ReadByte()
	if err != nil || userLen == 0 {
		return false
	}
	user := make([]byte, int(userLen))
	if _, err := io.ReadFull(br, user); err != nil {
		return false
	}
	passLen, err := br.ReadByte()
	if err != nil {
		return false
	}
	pass := make([]byte, int(passLen))
	if _, err := io.ReadFull(br, pass); err != nil {
		return false
	}
	if s.cfg.Credentials == nil || string(user) != s.cfg.Credentials.Username || string(pass) != s.cfg.Credentials.Password {
		_, _ = conn.Write([]byte{1, 1})
		return false
	}
	_, _ = conn.Write([]byte{1, 0})
	return true
}

func (s *Server) handleHTTP(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		writeHTTPError(conn, http.StatusMethodNotAllowed)
		return
	}
	if !s.authenticated(req.Header.Get("Proxy-Authorization")) {
		_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"tunnel\"\r\nContent-Length: 0\r\n\r\n")
		return
	}
	upstream, err := s.dial(ctx, req.Host)
	if err != nil {
		writeHTTPError(conn, http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	proxyCopy(ctx, conn, br, upstream, s.cfg.IdleTimeout)
}

func (s *Server) dial(ctx context.Context, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	defer cancel()
	return s.cfg.DialContext(ctx, "tcp", address)
}

type socksTarget struct {
	Command byte
	Address string
}

func readSOCKS5Target(br *bufio.Reader) (socksTarget, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(br, header); err != nil {
		return socksTarget{}, err
	}
	if header[0] != 5 {
		return socksTarget{}, ErrUnsupported
	}
	var host string
	switch header[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return socksTarget{}, err
		}
		host = net.IP(b).String()
	case 3:
		length, err := br.ReadByte()
		if err != nil || length == 0 {
			return socksTarget{}, ErrUnsupported
		}
		b := make([]byte, int(length))
		if _, err := io.ReadFull(br, b); err != nil {
			return socksTarget{}, err
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return socksTarget{}, err
		}
		host = net.IP(b).String()
	default:
		return socksTarget{}, ErrUnsupported
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(br, port); err != nil {
		return socksTarget{}, err
	}
	return socksTarget{Command: header[1], Address: net.JoinHostPort(host, fmt.Sprintf("%d", uint16(port[0])<<8|uint16(port[1])))}, nil
}

func writeSOCKS5Reply(w io.Writer, code byte) error {
	_, err := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func writeHTTPError(w io.Writer, status int) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status))
}

func proxyCopy(ctx context.Context, left net.Conn, buffered *bufio.Reader, right net.Conn, idle time.Duration) {
	// 握手期限只约束协商阶段。双向共用空闲计时器，单向传输也能续期，
	// 到期时关闭两端，唤醒阻塞在读或写上的转发协程。
	_ = left.SetDeadline(time.Time{})
	stop := sync.OnceFunc(func() {
		_ = left.Close()
		_ = right.Close()
	})
	unregister := context.AfterFunc(ctx, stop)
	defer unregister()
	timer := time.AfterFunc(idle, stop)
	defer timer.Stop()
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst net.Conn, src io.Reader) {
		defer wg.Done()
		defer stop()
		_, _ = io.Copy(dst, &activityReader{Reader: src, timer: timer, idle: idle})
	}
	go copyOne(left, right)
	// 代理握手和首段业务数据可能在同一次读取中到达。
	go copyOne(right, buffered)
	wg.Wait()
}

type activityReader struct {
	io.Reader
	timer *time.Timer
	idle  time.Duration
}

func (r *activityReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.timer.Reset(r.idle)
	}
	return n, err
}

func containsByte(values []byte, want byte) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
