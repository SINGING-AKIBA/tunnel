package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// 每个混合端口先识别首字节，再把带预读数据的单条连接交给 net/http。
// 等到 HTTP 服务关闭连接或 CONNECT 转发结束，才能释放代理会话。
type httpConn struct {
	net.Conn
	reader   *bufio.Reader
	done     chan struct{}
	accepted bool
	timer    *time.Timer
	idle     time.Duration
}

func (c *httpConn) Addr() net.Addr { return c.LocalAddr() }

func (c *httpConn) Accept() (net.Conn, error) {
	if !c.accepted {
		c.accepted = true
		return c, nil
	}
	<-c.done
	return nil, net.ErrClosed
}

func (c *httpConn) Read(b []byte) (int, error) {
	n, err := c.reader.Read(b)
	if n > 0 {
		c.timer.Reset(c.idle)
	}
	return n, err
}

func (c *httpConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.timer.Reset(c.idle)
	}
	return n, err
}

func (s *Server) handleHTTP(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &httpConn{Conn: conn, reader: br, done: make(chan struct{}), idle: s.cfg.IdleTimeout}
	c.timer = time.AfterFunc(c.idle, func() { cancel(); _ = conn.Close() })
	defer c.timer.Stop()

	// 不读取环境变量里的 HTTP_PROXY，不复用系统传输层。请求和隧道共用
	// 已注入的拨号器及其 DNS 策略，连接池的寿命也限制在本次会话内。
	transport := &http.Transport{
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			return s.dial(ctx, addr)
		},
		DisableCompression:    true,
		IdleConnTimeout:       c.idle,
		MaxIdleConns:          4,
		ExpectContinueTimeout: time.Second,
	}
	defer transport.CloseIdleConnections()
	forward := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(r *httputil.ProxyRequest) {
			// 标准库已剥离逐跳头、代理鉴权和转发来源。目标只取绝对 URI。
			r.Out.Host = r.In.URL.Host
			r.Out.RequestURI = ""
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			r.Out.Trailer = nil
		},
		ModifyResponse: func(r *http.Response) error {
			// 仅允许 CONNECT 接管连接，源站也不能冒充本地代理发起鉴权。
			if r.StatusCode == http.StatusSwitchingProtocols || r.StatusCode == http.StatusProxyAuthRequired {
				return ErrUnsupported
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
	}
	server := http.Server{
		BaseContext:                  func(net.Listener) context.Context { return ctx },
		IdleTimeout:                  c.idle,
		ReadHeaderTimeout:            c.idle,
		DisableGeneralOptionsHandler: true,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				close(c.done)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !s.authenticated(r.Header.Get("Proxy-Authorization")) {
				w.Header().Set("Proxy-Authenticate", "Basic realm=\"tunnel\"")
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
			if r.Method == http.MethodConnect {
				s.connectHTTP(w, r, c.done)
				return
			}
			if r.URL.Scheme != "http" || r.URL.User != nil || !validAuthority(r.URL.Host, false) || r.Header.Get("Upgrade") != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			forward.ServeHTTP(w, r)
		}),
	}
	_ = server.Serve(c)
}

func validAuthority(addr string, requirePort bool) bool {
	if addr == "" || strings.ContainsAny(addr, "/?#@\\") {
		return false
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil && !requirePort {
		host, port, err = net.SplitHostPort(addr + ":80")
	}
	if err != nil || host == "" {
		return false
	}
	if strings.HasPrefix(addr, "[") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return false
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

func (s *Server) connectHTTP(w http.ResponseWriter, r *http.Request, done chan struct{}) {
	if r.RequestURI != r.Host || !validAuthority(r.Host, true) || r.ContentLength != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	upstream, err := s.dial(r.Context(), r.Host)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	local, buffer, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	// Hijack 后 net/http 不再发送 StateClosed。
	defer close(done)
	defer local.Close()
	if _, err := io.WriteString(local, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	proxyCopy(r.Context(), local, buffer.Reader, upstream, s.cfg.IdleTimeout)
}
