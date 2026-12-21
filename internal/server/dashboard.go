package server

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/log"
	"tunnel/internal/util"
	"tunnel/internal/wireguard"
)

//go:embed all:web
var webFS embed.FS

// Dashboard 服务端 Web 管理面板。
type Dashboard struct {
	server *Server
	mux    *http.ServeMux

	// 登录会话
	sessMu   sync.Mutex
	sessions map[string]time.Time

	// 登录失败计数：来源 IP -> 失败次数与封禁到期时间。
	// 面板可能暴露在公网，没有退避的话口令可被无限速爆破。
	failMu sync.Mutex
	fails  map[string]*failState
}

// failState 单个来源 IP 的登录失败状态。
type failState struct {
	count     int
	blockedTo time.Time
}

// 登录失败退避参数：连续失败 maxLoginFails 次后封禁 loginBlockFor。
const (
	maxLoginFails = 5
	loginBlockFor = 5 * time.Minute
)

// NewDashboard 创建面板并注册路由。
func NewDashboard(s *Server) *Dashboard {
	d := &Dashboard{
		server:   s,
		mux:      http.NewServeMux(),
		sessions: make(map[string]time.Time),
		fails:    make(map[string]*failState),
	}
	d.routes()
	return d
}

// Handler 返回面板的 HTTP 处理器。
func (d *Dashboard) Handler() http.Handler { return d.mux }

func (d *Dashboard) routes() {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Errorf("加载面板静态资源失败: %v", err)
		return
	}
	fileServer := http.FileServer(http.FS(sub))

	d.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			if !d.authorized(r) {
				http.ServeFileFS(w, r, sub, "login.html")
				return
			}
			http.ServeFileFS(w, r, sub, "index.html")
			return
		}
		// 静态资源放行
		fileServer.ServeHTTP(w, r)
	})

	d.mux.HandleFunc("/api/login", d.handleLogin)
	d.mux.HandleFunc("/api/logout", d.handleLogout)

	// WireGuard 设备管理 API 使用同一面板会话鉴权，不返回私钥。
	if registry := d.server.WireGuardRegistry(); registry != nil {
		api := wireguard.NewAPIWithReadiness(registry, d.authorized, d.server.syncWireGuard, d.server.ControlTLSFingerprint, d.server.WireGuardReady)
		d.mux.Handle("/api/wireguard/", api)
	}

	// 以下均需鉴权
	d.mux.HandleFunc("/api/wireguard/diagnostics", d.auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, d.server.wireGuardDiagnostics())
	}))
	d.mux.HandleFunc("/api/wireguard/egress-ports", d.auth(d.server.handleWireGuardEgress))
	d.mux.HandleFunc("/api/stats", d.auth(d.handleStats))
	d.mux.HandleFunc("/api/clients", d.auth(d.handleClients))
	d.mux.HandleFunc("/api/proxies", d.auth(d.handleProxies))
	d.mux.HandleFunc("/api/logs", d.auth(d.handleLogs))
	d.mux.HandleFunc("/api/config", d.auth(d.handleConfig))
	// 首次查看可能创建控制证书，只有管理员显式请求时才执行。
	d.mux.HandleFunc("/api/control/fingerprint", d.auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "仅支持 POST"})
			return
		}
		if err := http.NewCrossOriginProtection().Check(r); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "请从受信任的服务端面板操作"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		pin := d.server.ControlTLSFingerprint()
		if pin == "" {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "无法读取控制证书，请检查证书、私钥路径及文件权限并重启服务"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"controlFingerprint": pin})
	}))
	d.mux.HandleFunc("/api/mcp/config", d.auth(d.handleMCPConfig))
	d.mux.HandleFunc("/api/kick", d.auth(d.handleKick))
}

// requestUsesHTTPS 判断请求是否直接使用 TLS，或经过反向代理转发 HTTPS。
func requestUsesHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(proto, "https")
}

// ============================================================
// 鉴权
// ============================================================

func (d *Dashboard) checkAuth(user, pwd string) bool {
	cfg := d.server.Config()
	uok := subtle.ConstantTimeCompare([]byte(user), []byte(cfg.DashboardUser)) == 1
	pok := subtle.ConstantTimeCompare([]byte(pwd), []byte(cfg.DashboardPwd)) == 1
	return uok && pok
}

func (d *Dashboard) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	// 请求体限长：/api/login 未鉴权可达，不限长的话一条超大请求体就能吃满内存
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)

	ip := clientIP(r)
	if ok, wait := d.loginAllowed(ip); !ok {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error": fmt.Sprintf("登录失败次数过多，请 %d 秒后再试", int(wait.Seconds())+1),
		})
		return
	}

	var body struct {
		User string `json:"user"`
		Pwd  string `json:"pwd"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求体解析失败"})
		return
	}
	if !d.checkAuth(body.User, body.Pwd) {
		d.recordLoginFail(ip)
		log.Warnf("面板登录失败 from %s", ip)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "用户名或密码错误"})
		return
	}
	d.clearLoginFail(ip)

	token, err := util.SecureRandomToken(16)
	if err != nil {
		log.Errorf("生成面板会话令牌失败: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成登录会话失败"})
		return
	}
	d.sessMu.Lock()
	d.sessions[token] = time.Now().Add(12 * time.Hour)
	d.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "tunnel_srv_sess",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   requestUsesHTTPS(r),
		// SameSite=Lax：挡掉第三方页面发起的 CSRF（顶层导航仍会带 Cookie）
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(12 * time.Hour),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// clientIP 取来源 IP（去掉端口）。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// loginAllowed 判断来源 IP 当前是否允许尝试登录。
func (d *Dashboard) loginAllowed(ip string) (bool, time.Duration) {
	d.failMu.Lock()
	defer d.failMu.Unlock()
	st := d.fails[ip]
	if st == nil {
		return true, 0
	}
	if time.Now().Before(st.blockedTo) {
		return false, time.Until(st.blockedTo)
	}
	return true, 0
}

// recordLoginFail 记一次失败，累计到阈值即封禁一段时间。
func (d *Dashboard) recordLoginFail(ip string) {
	d.failMu.Lock()
	defer d.failMu.Unlock()
	st := d.fails[ip]
	if st == nil {
		st = &failState{}
		d.fails[ip] = st
	}
	st.count++
	if st.count >= maxLoginFails {
		st.blockedTo = time.Now().Add(loginBlockFor)
		st.count = 0
	}
}

// clearLoginFail 登录成功后清除该 IP 的失败记录。
func (d *Dashboard) clearLoginFail(ip string) {
	d.failMu.Lock()
	delete(d.fails, ip)
	d.failMu.Unlock()
}

func (d *Dashboard) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("tunnel_srv_sess"); err == nil {
		d.sessMu.Lock()
		delete(d.sessions, c.Value)
		d.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "tunnel_srv_sess", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (d *Dashboard) authorized(r *http.Request) bool {
	c, err := r.Cookie("tunnel_srv_sess")
	if err != nil {
		return false
	}
	d.sessMu.Lock()
	exp, ok := d.sessions[c.Value]
	d.sessMu.Unlock()
	return ok && time.Now().Before(exp)
}

// auth 包装需要登录的处理器。
func (d *Dashboard) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !d.authorized(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未登录或登录已过期"})
			return
		}
		h(w, r)
	}
}

// ============================================================
// API 处理器
// ============================================================

// ProxyView 面板展示用隧道信息。
type ProxyView struct {
	ClientRunID string `json:"clientRunId"`
	ClientHost  string `json:"clientHost"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	LocalAddr   string `json:"localAddr"`
	RemoteAddr  string `json:"remoteAddr"`
	RemotePort  int    `json:"remotePort"`
	Domain      string `json:"domain"`
	TrafficIn   uint64 `json:"trafficIn"`
	TrafficOut  uint64 `json:"trafficOut"`
	Conns       uint64 `json:"conns"`
	OnlineDur   string `json:"onlineDur"`
}

func (d *Dashboard) handleStats(w http.ResponseWriter, r *http.Request) {
	cfg := d.server.Config()
	clients := d.server.Hub().All()

	var totalIn, totalOut, totalConn uint64
	proxyCount := 0
	for _, c := range clients {
		for _, p := range c.Proxies() {
			proxyCount++
			totalIn += p.TrafficIn()
			totalOut += p.TrafficOut()
			totalConn += p.ConnCount()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":       Version,
		"bindAddr":      fmt.Sprintf("%s:%d", cfg.BindAddr, cfg.BindPort),
		"uptime":        util.FormatDuration(time.Since(d.server.Hub().StartTime())),
		"uptimeSec":     int64(time.Since(d.server.Hub().StartTime()).Seconds()),
		"clients":       len(clients),
		"proxies":       proxyCount,
		"trafficIn":     totalIn,
		"trafficOut":    totalOut,
		"trafficInFmt":  util.FormatBytes(totalIn),
		"trafficOutFmt": util.FormatBytes(totalOut),
		"conns":         totalConn,
	})
}

func (d *Dashboard) handleClients(w http.ResponseWriter, r *http.Request) {
	clients := d.server.Hub().All()
	out := make([]ClientInfo, 0, len(clients))
	for _, c := range clients {
		out = append(out, c.Info())
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out})
}

func (d *Dashboard) handleProxies(w http.ResponseWriter, r *http.Request) {
	clients := d.server.Hub().All()
	out := make([]ProxyView, 0)
	for _, c := range clients {
		info := c.Info()
		for _, p := range c.Proxies() {
			out = append(out, ProxyView{
				ClientRunID: c.runID,
				ClientHost:  info.Hostname,
				Name:        p.Name(),
				Type:        p.Conf().Type,
				LocalAddr:   fmt.Sprintf("%s:%d", p.Conf().LocalIP, p.Conf().LocalPort),
				RemoteAddr:  p.RemoteAddr(),
				RemotePort:  p.RemotePort(),
				Domain:      p.vhostDomain,
				TrafficIn:   p.TrafficIn(),
				TrafficOut:  p.TrafficOut(),
				Conns:       p.ConnCount(),
				OnlineDur:   util.FormatDuration(time.Since(p.StartTime())),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxies": out})
}

func (d *Dashboard) handleLogs(w http.ResponseWriter, r *http.Request) {
	n := 200
	if v := r.URL.Query().Get("n"); v != "" {
		if x, err := strconv.Atoi(v); err == nil && x > 0 {
			n = x
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": log.Entries(n)})
}

// updateServerSettings 将面板提交的完整配置快照合并到最新 Store 状态。
//
// baseline 是页面读取配置时的快照；只应用相对 baseline 真正修改过的字段，
// 避免两个管理请求同时保存不同字段时，后提交的旧快照覆盖先提交的新值。
func updateServerSettings(store *config.Store[config.ServerConfig], baseline, incoming config.ServerConfig) (bool, error) {
	needRestart := false
	err := store.Update(func(cfg *config.ServerConfig) {
		before := *cfg
		if incoming.BindAddr != baseline.BindAddr {
			cfg.BindAddr = incoming.BindAddr
		}
		if incoming.BindPort != baseline.BindPort {
			cfg.BindPort = incoming.BindPort
		}
		if incoming.DashboardPort != baseline.DashboardPort {
			cfg.DashboardPort = incoming.DashboardPort
		}
		if incoming.DashboardUser != baseline.DashboardUser {
			cfg.DashboardUser = incoming.DashboardUser
		}
		if incoming.DashboardPwd != "" && incoming.DashboardPwd != "********" && incoming.DashboardPwd != baseline.DashboardPwd {
			cfg.DashboardPwd = incoming.DashboardPwd
		}
		if incoming.Token != "" && incoming.Token != "********" && incoming.Token != baseline.Token {
			cfg.Token = incoming.Token
		}
		if incoming.WireGuardRequireApproval != baseline.WireGuardRequireApproval {
			cfg.WireGuardRequireApproval = incoming.WireGuardRequireApproval
		}
		if incoming.SubDomainHost != baseline.SubDomainHost {
			cfg.SubDomainHost = incoming.SubDomainHost
		}
		if incoming.AllowPorts != baseline.AllowPorts {
			cfg.AllowPorts = incoming.AllowPorts
		}
		if incoming.MaxPortsPerClient != baseline.MaxPortsPerClient {
			cfg.MaxPortsPerClient = incoming.MaxPortsPerClient
		}
		if incoming.LogLevel != baseline.LogLevel {
			cfg.LogLevel = incoming.LogLevel
		}
		if incoming.DashboardAddr != baseline.DashboardAddr {
			cfg.DashboardAddr = incoming.DashboardAddr
		}

		vhostBindAddr := incoming.VhostBindAddr
		if vhostBindAddr == "" {
			vhostBindAddr = baseline.VhostBindAddr
			if vhostBindAddr == "" {
				vhostBindAddr = "127.0.0.1"
			}
		}
		if vhostBindAddr != baseline.VhostBindAddr {
			cfg.VhostBindAddr = vhostBindAddr
		}
		if incoming.VhostHTTPPort != baseline.VhostHTTPPort {
			cfg.VhostHTTPPort = incoming.VhostHTTPPort
		}
		if incoming.VhostHTTPSPort != baseline.VhostHTTPSPort {
			cfg.VhostHTTPSPort = incoming.VhostHTTPSPort
		}

		needRestart = cfg.BindAddr != before.BindAddr ||
			cfg.BindPort != before.BindPort ||
			cfg.DashboardAddr != before.DashboardAddr ||
			cfg.DashboardPort != before.DashboardPort ||
			cfg.VhostBindAddr != before.VhostBindAddr ||
			cfg.VhostHTTPPort != before.VhostHTTPPort ||
			cfg.VhostHTTPSPort != before.VhostHTTPSPort
	})
	return needRestart, err
}

func (d *Dashboard) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := d.server.Config()
		// 不回传密码明文，用占位符；前端保留原值则不改
		view := cfg
		if view.DashboardPwd != "" {
			view.DashboardPwd = "********"
		}
		if view.Token != "" {
			view.Token = "********"
		}
		writeJSON(w, http.StatusOK, view)
	case http.MethodPost:
		// 请求体限长，避免超大 JSON 吃满内存
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)

		var raw json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "配置解析失败: " + err.Error()})
			return
		}
		var request struct {
			Baseline *config.ServerConfig `json:"baseline"`
			Config   *config.ServerConfig `json:"config"`
		}
		if err := json.Unmarshal(raw, &request); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "配置解析失败: " + err.Error()})
			return
		}

		cur := d.server.Config()
		baseline := cur
		var incoming config.ServerConfig
		if request.Config != nil {
			incoming = *request.Config
			if request.Baseline != nil {
				baseline = *request.Baseline
			}
		} else if err := json.Unmarshal(raw, &incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "配置解析失败: " + err.Error()})
			return
		}

		// Older dashboard/API clients do not know this optional field. Preserve
		// the current policy when it is omitted instead of silently disabling it.
		var topLevel map[string]json.RawMessage
		if err := json.Unmarshal(raw, &topLevel); err == nil {
			policyFields := topLevel
			if nested, ok := topLevel["config"]; ok {
				var nestedFields map[string]json.RawMessage
				if json.Unmarshal(nested, &nestedFields) == nil {
					policyFields = nestedFields
				}
			}
			if _, supplied := policyFields["wireguardRequireApproval"]; !supplied {
				incoming.WireGuardRequireApproval = cur.WireGuardRequireApproval
			}
		}
		if incoming.BindPort <= 0 || incoming.BindPort > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bindPort 非法"})
			return
		}
		if incoming.DashboardPort <= 0 || incoming.DashboardPort > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "dashboardPort 非法"})
			return
		}
		// 0 表示不启用，非 0 时必须是合法端口
		if incoming.VhostHTTPPort < 0 || incoming.VhostHTTPPort > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "vhostHttpPort 非法"})
			return
		}
		if incoming.VhostHTTPSPort < 0 || incoming.VhostHTTPSPort > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "vhostHttpsPort 非法"})
			return
		}
		if _, err := parseAllowPorts(incoming.AllowPorts); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "allowPorts 非法: " + err.Error()})
			return
		}
		needRestart, err := updateServerSettings(d.server.store, baseline, incoming)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存失败: " + err.Error()})
			return
		}
		log.SetLevel(log.ParseLevel(d.server.Config().LogLevel))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"needRestart": needRestart,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (d *Dashboard) handleKick(w http.ResponseWriter, r *http.Request) {
	// 必须是 POST：GET 改状态时，管理员只要访问一个带
	// /api/kick?runId=xxx 的第三方链接（顶层导航会带上 Lax Cookie）就会被踢客户端
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	runID := strings.TrimSpace(r.URL.Query().Get("runId"))
	if runID == "" {
		_ = r.ParseForm()
		runID = strings.TrimSpace(r.FormValue("runId"))
	}
	if runID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 runId"})
		return
	}
	c := d.server.Hub().Get(runID)
	if c == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "客户端不存在或已离线"})
		return
	}
	c.Close()
	log.Infof("管理员踢出客户端 %s", runID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// writeJSON 统一 JSON 响应。
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
