package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/diagnostics"
	"tunnel/internal/log"
)

// 公网入口的证书、路由与监听器一起切换。只有配置已通过校验且成功保存后才发布。
type mcpService struct {
	// 摘要只索引当前活跃授权。永久授权重连后的 runID 会变化。
	grants  sync.Map // map[string]*publicGrant
	mu      sync.Mutex
	active  atomic.Pointer[mcpEndpoint]
	failure error
}

type mcpEndpoint struct {
	url     string
	addr    string
	cert    *tls.Certificate
	handler http.Handler
	server  *http.Server
}

func (m *mcpService) publicURL() string {
	if ep := m.active.Load(); ep != nil {
		return ep.url
	}
	return ""
}

func (m *mcpService) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ep := m.active.Swap(nil); ep != nil {
		_ = ep.server.Close()
	}
}

func (s *Server) startMCP(cfg config.ServerConfig) error {
	s.mcp.mu.Lock()
	defer s.mcp.mu.Unlock()
	if s.store != nil {
		cfg = s.store.Get()
	}
	s.mcp.failure = s.applyMCPLocked(cfg, false)
	return s.mcp.failure
}

func readMCPPEM(path string) ([]byte, error) {
	if strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") {
		return nil, errors.New("只支持服务器本地证书文件")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return nil, errors.New("文件不存在、不可读或超过 2 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("服务账号无权读取文件")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if err != nil || len(data) > 2<<20 {
		return nil, errors.New("文件读取失败或超过 2 MiB")
	}
	return data, nil
}

// 仅在管理员提交表单时补全地址，避免升级后自动启用原来无效的配置。
func parseMCPPublicURL(raw string, proxy, fromPanel bool) (*url.URL, error) {
	if strings.ContainsAny(raw, "?#@") {
		return nil, errors.New("公网 MCP 地址不能包含账号、密码、查询参数或 # 片段")
	}
	if strings.Contains(raw, `\`) {
		return nil, errors.New("请去掉地址中的反斜杠，例如 https://mcp.example.com/mcp")
	}
	if fromPanel && !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("请检查公网域名和端口，例如 https://mcp.example.com:9443/mcp")
	}
	if strings.Contains(u.Hostname(), ":") && (net.ParseIP(u.Hostname()) == nil || !strings.HasPrefix(u.Host, "[")) {
		return nil, errors.New("请检查公网端口。IPv6 地址需用方括号包裹")
	}
	if proxy && u.Scheme == "http" {
		return nil, errors.New("请填 Nginx 对外的 HTTPS 地址，例如 https://mcp.example.com/mcp。本机 HTTP 地址只用于 Nginx 转发")
	}
	if u.Scheme != "https" {
		return nil, errors.New("公网 MCP 地址必须使用 HTTPS，例如 https://mcp.example.com/mcp")
	}
	if fromPanel {
		switch u.EscapedPath() {
		case "", "/", "/mcp/":
			u.Path = "/mcp"
		}
	}
	if u.EscapedPath() != "/mcp" || (!fromPanel && raw != "https://"+u.Host+"/mcp") {
		return nil, errors.New("公网 MCP 的路径必须是 /mcp，例如 https://mcp.example.com/mcp")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("公网 MCP 端口必须在 1 到 65535 之间")
		}
		if fromPanel && n == 443 {
			u.Host = strings.TrimSuffix(u.Host, ":"+p)
		}
	}
	return u, nil
}

func (s *Server) prepareMCP(cfg config.ServerConfig, fromPanel bool) (*mcpEndpoint, error) {
	if cfg.MCPPublicURL == "" {
		if cfg.MCPProxyPort != 0 || cfg.MCPTLSCertPath != "" || cfg.MCPTLSKeyPath != "" {
			return nil, errors.New("请填写公网 MCP 地址")
		}
		return nil, nil
	}
	proxy := cfg.MCPProxyPort != 0
	u, err := parseMCPPublicURL(cfg.MCPPublicURL, proxy, fromPanel)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ep := &mcpEndpoint{url: u.String(), addr: net.JoinHostPort(cfg.BindAddr, port), handler: s.mcpHandler(u.Host, proxy)}
	if proxy {
		if cfg.MCPProxyPort < 1 || cfg.MCPProxyPort > 65535 || cfg.MCPTLSCertPath != "" || cfg.MCPTLSKeyPath != "" {
			return nil, errors.New("反代端口必须在 1 到 65535 之间，反代模式请在代理上配置证书")
		}
		ep.addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.MCPProxyPort))
	} else {
		if cfg.MCPTLSCertPath == "" || cfg.MCPTLSKeyPath == "" {
			return nil, errors.New("请填写服务器上的证书和私钥文件路径")
		}
		chain, err := readMCPPEM(cfg.MCPTLSCertPath)
		if err != nil {
			return nil, fmt.Errorf("读取公网证书失败，%w", err)
		}
		key, err := readMCPPEM(cfg.MCPTLSKeyPath)
		if err != nil {
			return nil, fmt.Errorf("读取公网私钥失败，%w", err)
		}
		pair, err := tls.X509KeyPair(chain, key)
		if err != nil {
			return nil, errors.New("证书和私钥格式错误或不匹配，请检查 PEM 文件")
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || leaf.VerifyHostname(u.Hostname()) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
			return nil, errors.New("公网证书与主机不匹配或不在有效期内")
		}
		ep.cert = &pair
	}
	if err := s.ensureControlTLS(); err != nil {
		return nil, fmt.Errorf("初始化控制证书失败: %w", err)
	}
	return ep, nil
}

// 调用方持有 mcp.mu。切换端口时先占用新端口，写盘失败则关闭新监听，保留旧入口。
func (s *Server) applyMCPLocked(cfg config.ServerConfig, save bool) error {
	if s.isClosed() {
		return errors.New("服务正在关闭")
	}
	next, err := s.prepareMCP(cfg, save)
	if err != nil {
		return err
	}
	old := s.mcp.active.Load()
	var ln net.Listener
	if next != nil {
		cfg.MCPPublicURL = next.url
		if old != nil && old.addr == next.addr && (old.cert == nil) == (next.cert == nil) {
			next.server = old.server
		} else {
			ln, err = net.Listen("tcp", next.addr)
			if err != nil {
				return fmt.Errorf("无法监听 %s，请检查端口占用和服务权限", next.addr)
			}
			next.server, ln = s.newMCPListener(ln, next.cert != nil)
		}
	}
	if save {
		err = s.store.Update(func(current *config.ServerConfig) {
			current.MCPPublicURL = cfg.MCPPublicURL
			current.MCPProxyPort = cfg.MCPProxyPort
			current.MCPTLSCertPath = cfg.MCPTLSCertPath
			current.MCPTLSKeyPath = cfg.MCPTLSKeyPath
		})
		if err != nil {
			if ln != nil {
				_ = ln.Close()
			}
			return errors.New("保存失败，请检查服务端配置目录的写入权限")
		}
	}
	changed := s.mcp.publicURL() != cfg.MCPPublicURL
	s.mcp.active.Store(next)
	s.mcp.failure = nil
	if ln != nil {
		go s.serveMCP(next.server, ln)
	}
	if old != nil && (next == nil || next.server != old.server) {
		_ = old.server.Close()
	}
	if changed {
		s.notifyMCPChange()
	}
	if next != nil {
		log.Infof("公网 MCP 地址 %s，监听 %s，控制连接证书 SHA-256 %s", next.url, next.addr, s.ControlTLSFingerprint())
	} else if old != nil {
		log.Infof("公网 MCP 已关闭")
	}
	return nil
}

func (s *Server) notifyMCPChange() {
	for _, ctl := range s.ctlHub.All() {
		if !ctl.mcpAllowed {
			continue
		}
		ctl.revokeMCP("")
		select {
		case ctl.mcpChanged <- struct{}{}:
		default:
		}
	}
}

func (s *Server) newMCPListener(ln net.Listener, secure bool) (*http.Server, net.Listener) {
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      25 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ep := s.mcp.active.Load()
		if ep == nil || ep.server != srv {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ep.handler.ServeHTTP(w, r)
	})
	if secure {
		ln = tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			ep := s.mcp.active.Load()
			if ep == nil || ep.server != srv {
				return nil, errors.New("公网 MCP 已关闭")
			}
			return ep.cert, nil
		}})
	}
	return srv, ln
}

func (s *Server) serveMCP(srv *http.Server, ln net.Listener) {
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.mcp.mu.Lock()
		defer s.mcp.mu.Unlock()
		if current := s.mcp.active.Load(); current != nil && current.server == srv {
			s.mcp.active.Store(nil)
			s.mcp.failure = errors.New("监听异常中断，请检查服务端日志后重新应用")
			s.notifyMCPChange()
			log.Errorf("公网 MCP 监听失败: %v", err)
		}
	}
}

func (s *Server) mcpHandler(host string, proxy bool) http.Handler {
	slots := make(chan struct{}, 32)
	var handlers sync.Map // 按工具集缓存，设备和凭据只存在于本次请求中。
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.EscapedPath() != "/mcp" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		origin := r.Header.Values("Origin")
		if !strings.EqualFold(host, r.Host) || (len(origin) > 0 && (len(origin) != 1 || !strings.EqualFold(origin[0], "https://"+host))) ||
			(!proxy && r.TLS == nil) || (proxy && r.Header.Get("X-Forwarded-Proto") != "https") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		devices := s.authenticateMCP(r)
		if devices == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="tunnel-mcp"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if !devices.allowRequest() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		// 鉴权在此结束，凭据不进入工具参数或工具上下文。
		r.Header.Del("Authorization")
		profile := devices.profile
		h, ok := handlers.Load(profile)
		if !ok {
			h, _ = handlers.LoadOrStore(profile, newMCPToolHandler(profile))
		}
		ctx := context.WithValue(r.Context(), mcpDevicesKey{}, devices)
		h.(http.Handler).ServeHTTP(w, r.WithContext(ctx))
	})
}

const maxMCPDevices = 32

func (s *Server) authenticateMCP(r *http.Request) *mcpDevices {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return nil
	}
	scheme, token, _ := strings.Cut(headers[0], " ")
	if !strings.EqualFold(scheme, "Bearer") || len(token) > maxMCPDevices*82-1 {
		return nil
	}
	parts := strings.Split(token, "~")
	if len(parts) > maxMCPDevices {
		return nil
	}
	seen := make(map[string]bool, len(parts))
	grants := make([]*publicGrant, len(parts))
	for i, part := range parts {
		id, secret, _ := strings.Cut(part, ".")
		if len(id) != 16 || len(secret) != 64 {
			return nil
		}
		if _, err := hex.DecodeString(id + secret); err != nil {
			return nil
		}
		hash := diagnostics.GrantHash(part)
		if seen[hash] {
			return nil
		}
		seen[hash] = true
		if v, ok := s.mcp.grants.Load(hash); ok {
			if g := v.(*publicGrant); g.valid() {
				grants[i] = g
			}
		}
	}
	return newMCPDevices(grants)
}
