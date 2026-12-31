package client

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/log"
	"tunnel/internal/msg"
	"tunnel/internal/systemproxy"
	"tunnel/internal/util"
	"tunnel/internal/wireguard"
)

//go:embed all:web
var webFS embed.FS

// Dashboard 客户端本地 Web 面板。
type Dashboard struct {
	client   *Client
	flushDNS func(context.Context) error
	mux      *http.ServeMux

	sessMu        sync.Mutex
	sessions      map[string]time.Time
	launchTicket  string
	launchOrigin  string
	launchExpires time.Time
	elevate       func() error
	elevateMu     sync.Mutex
}

// NewDashboard 创建客户端面板。
func NewDashboard(c *Client) *Dashboard {
	d := &Dashboard{
		client:   c,
		flushDNS: flushLocalDNS,
		mux:      http.NewServeMux(),
		sessions: make(map[string]time.Time),
	}
	d.routes()
	return d
}

// Handler 返回面板 HTTP 处理器。
func (d *Dashboard) Handler() http.Handler { return d.mux }

func (d *Dashboard) routes() {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Errorf("加载客户端面板资源失败: %v", err)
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
		fileServer.ServeHTTP(w, r)
	})

	// 无需登录：桌面外壳用它判断端口上跑的是不是本程序（单实例检测）
	d.mux.HandleFunc("/api/ping", d.handlePing)

	d.mux.HandleFunc("/api/login", d.handleLogin)
	d.mux.HandleFunc("/api/logout", d.handleLogout)
	d.mux.HandleFunc("/api/quit", d.auth(d.handleQuit))
	d.mux.HandleFunc("/api/status", d.auth(d.handleStatus))
	d.mux.HandleFunc("/api/diagnostics", d.auth(d.handleDiagnostics))
	d.mux.HandleFunc("/api/wireguard/status", d.auth(d.handleWireGuardStatus))
	d.mux.HandleFunc("/api/wireguard/check", d.auth(d.handleWireGuardCheck))
	d.mux.HandleFunc("/api/wireguard/region", d.auth(d.handleProxyRegion))
	d.mux.HandleFunc("/api/wireguard/capabilities", d.auth(d.handleWireGuardCapabilities))
	d.mux.HandleFunc("/api/wireguard/connect", d.auth(d.handleWireGuardConnect))
	d.mux.HandleFunc("/api/wireguard/keygen", d.auth(d.handleWireGuardKeygen))
	d.mux.HandleFunc("/api/wireguard/disconnect", d.auth(d.handleWireGuardDisconnect))
	d.mux.HandleFunc("/api/wireguard/cancel-enrollment", d.auth(d.handleCancelEnrollment))
	d.mux.HandleFunc("/api/proxies", d.auth(d.handleProxies))
	d.mux.HandleFunc("/api/logs", d.auth(d.handleLogs))
	d.mux.HandleFunc("/api/config", d.auth(d.handleConfig))
	d.mux.HandleFunc("/api/control/rotate-pin", d.auth(d.handleRotateControlPin))
	d.mux.HandleFunc("/api/reload", d.auth(d.handleReload))

	// 隧道级 CRUD（直接操作配置并热生效）
	d.mux.HandleFunc("/api/proxy/templates", d.auth(d.handleProxyTemplates))
	d.mux.HandleFunc("/api/proxy/save-ftp", d.auth(d.handleFTPProxySave))
	d.mux.HandleFunc("/api/proxy/list", d.auth(d.handleProxyList))
	d.mux.HandleFunc("/api/proxy/save", d.auth(d.handleProxySave))
	d.mux.HandleFunc("/api/proxy/delete", d.auth(d.handleProxyDelete))
	d.mux.HandleFunc("/api/proxy/toggle", d.auth(d.handleProxyToggle))
}

// proxyView 面板展示用：配置 + 运行时状态合并。
type proxyView struct {
	AppProtocol      string `json:"appProtocol"`
	Group            string `json:"group"`
	PassivePortStart int    `json:"passivePortStart"`
	PassivePortEnd   int    `json:"passivePortEnd"`
	Name             string `json:"name"`
	Type             string `json:"type"`
	LocalIP          string `json:"localIp"`
	LocalPort        int    `json:"localPort"`
	RemotePort       int    `json:"remotePort"`
	CustomDomain     string `json:"customDomain"`
	SubDomain        string `json:"subDomain"`
	Enabled          bool   `json:"enabled"`
	Online           bool   `json:"online"`
	RemoteAddr       string `json:"remoteAddr"`
	Domain           string `json:"domain"`
	Error            string `json:"error"`
	Conns            uint64 `json:"conns"`
	TrafficIn        uint64 `json:"trafficIn"`
	TrafficOut       uint64 `json:"trafficOut"`
}

// handleProxyTemplates 返回可用应用协议模板。
func (d *Dashboard) handleProxyTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"templates": msg.ProxyTemplates()})
}

// handleProxyList 返回配置中的隧道，并合并客户端侧运行状态。
func (d *Dashboard) handleProxyList(w http.ResponseWriter, r *http.Request) {
	cfg := d.client.Config()
	status := make(map[string]ProxyStatus)
	for _, s := range d.client.ProxyStatuses() {
		status[s.Name] = s
	}

	out := make([]proxyView, 0, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		if p == nil || p.AppProtocol == "ftp-passive" {
			continue
		}
		v := proxyView{
			AppProtocol:      p.AppProtocol,
			Group:            p.Group,
			PassivePortStart: p.PassivePortStart,
			PassivePortEnd:   p.PassivePortEnd,
			Name:             p.Name,
			Type:             p.Type,
			LocalIP:          p.LocalIP,
			LocalPort:        p.LocalPort,
			RemotePort:       p.RemotePort,
			CustomDomain:     p.CustomDomain,
			SubDomain:        p.SubDomain,
			Enabled:          p.Enabled,
		}
		if s, ok := status[p.Name]; ok {
			v.Online = s.Online
			v.RemoteAddr = s.RemoteAddr
			v.Domain = s.Domain
			v.Error = s.Error
			v.Conns = s.Conns
			v.TrafficIn = s.TrafficIn
			v.TrafficOut = s.TrafficOut
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxies": out})
}

// handleProxySave 新增或更新一条隧道（按名称匹配），保存后立即热生效。
func (d *Dashboard) handleProxySave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var p msg.ProxyConf
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "隧道配置解析失败: " + err.Error()})
		return
	}
	if err := validateProxies([]*msg.ProxyConf{&p}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	normalizeProxies([]*msg.ProxyConf{&p})

	// mode=add 时若名称已存在则报冲突，避免误覆盖既有隧道
	if r.URL.Query().Get("mode") == "add" {
		for _, e := range d.client.Config().Proxies {
			if e != nil && e.Name == p.Name {
				writeJSON(w, http.StatusConflict,
					map[string]any{"error": "隧道名称「" + p.Name + "」已存在，请换一个名称"})
				return
			}
		}
	}

	err := d.client.store.Update(func(c *config.ClientConfig) {
		idx := -1
		for i, e := range c.Proxies {
			if e != nil && e.Name == p.Name {
				idx = i
				break
			}
		}
		if idx >= 0 {
			c.Proxies[idx] = &p
		} else {
			c.Proxies = append(c.Proxies, &p)
		}
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存失败: " + err.Error()})
		return
	}

	log.Infof("隧道 %s 配置已保存，正在应用到服务端", p.Name)
	d.client.Reload()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type ftpProxyRequest struct {
	Name             string `json:"name"`
	LocalIP          string `json:"localIp"`
	ControlPort      int    `json:"controlPort"`
	PassivePortStart int    `json:"passivePortStart"`
	PassivePortEnd   int    `json:"passivePortEnd"`
	Enabled          bool   `json:"enabled"`
}

// handleFTPProxySave 创建或更新 FTP/FTPS 控制连接及固定被动端口范围。
// PASV 公网地址必须在内网 FTP 服务端配置；Tunnel 不解密或改写 FTP/FTPS 控制流。
func (d *Dashboard) handleFTPProxySave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var body ftpProxyRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "FTP 配置解析失败: " + err.Error()})
		return
	}
	proxies, err := buildFTPProxies(body.Name, body.LocalIP, body.ControlPort, body.PassivePortStart, body.PassivePortEnd, body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	body.Name = proxies[0].Name
	if err := validateProxies(proxies); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	normalizeProxies(proxies)

	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "add"
	}
	if mode != "add" && mode != "edit" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "mode 只允许 add 或 edit"})
		return
	}

	var conflict error
	err = d.client.store.Update(func(cfg *config.ClientConfig) {
		conflict = validateFTPProxyReplacement(cfg.Proxies, proxies, body.Name, mode)
		if conflict != nil {
			return
		}
		kept := make([]*msg.ProxyConf, 0, len(cfg.Proxies)+len(proxies))
		for _, current := range cfg.Proxies {
			if current != nil && current.Group == body.Name &&
				(current.AppProtocol == "ftp-control" || current.AppProtocol == "ftp-passive") {
				continue
			}
			kept = append(kept, current)
		}
		cfg.Proxies = append(kept, proxies...)
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存 FTP 配置失败: " + err.Error()})
		return
	}
	if conflict != nil {
		status := http.StatusConflict
		if mode == "edit" && strings.Contains(conflict.Error(), "不存在") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": conflict.Error()})
		return
	}
	d.client.Reload()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "proxyCount": len(proxies)})
}

// validateFTPProxyReplacement 在 Store 更新锁内检查名称、端口冲突和编辑目标，避免并发保存覆盖其他隧道。
func validateFTPProxyReplacement(existing, next []*msg.ProxyConf, group, mode string) error {
	groupExists := false
	for _, current := range existing {
		if current == nil {
			continue
		}
		isTargetGroup := current.Group == group &&
			(current.AppProtocol == "ftp-control" || current.AppProtocol == "ftp-passive")
		if isTargetGroup {
			if current.AppProtocol == "ftp-control" {
				groupExists = true
			}
			continue
		}
		for _, candidate := range next {
			if current.Name == candidate.Name {
				return fmt.Errorf("隧道名称 %s 已被其他配置使用", candidate.Name)
			}
			if strings.EqualFold(current.Type, "tcp") && strings.EqualFold(candidate.Type, "tcp") &&
				current.RemotePort > 0 && current.RemotePort == candidate.RemotePort {
				return fmt.Errorf("TCP 远端端口 %d 已被隧道 %s 使用", candidate.RemotePort, current.Name)
			}
		}
		if current.Name == group {
			return fmt.Errorf("隧道名称 %s 已被非 FTP 隧道使用", group)
		}
	}
	if mode == "add" && groupExists {
		return fmt.Errorf("FTP 隧道组 %s 已存在，请换一个名称", group)
	}
	if mode == "edit" && !groupExists {
		return fmt.Errorf("FTP 隧道组 %s 不存在", group)
	}
	return nil
}

// handleProxyDelete 删除一条隧道或整个关联隧道组。
func (d *Dashboard) handleProxyDelete(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少隧道名称"})
		return
	}
	found := false
	removed := make([]string, 0)
	err := d.client.store.Update(func(c *config.ClientConfig) {
		kept := make([]*msg.ProxyConf, 0, len(c.Proxies))
		for _, e := range c.Proxies {
			if e != nil && (e.Name == name || e.Group == name) {
				found = true
				removed = append(removed, e.Name)
				continue
			}
			kept = append(kept, e)
		}
		c.Proxies = kept
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "删除失败: " + err.Error()})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "隧道不存在"})
		return
	}
	for _, removedName := range removed {
		d.client.removeProxyStatus(removedName)
	}
	log.Infof("隧道组 %s 已删除，正在同步到服务端", name)
	d.client.Reload()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleProxyToggle 启用/停用一条隧道。
func (d *Dashboard) handleProxyToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求体解析失败"})
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少隧道名称"})
		return
	}

	found := false
	err := d.client.store.Update(func(c *config.ClientConfig) {
		for _, e := range c.Proxies {
			if e != nil && (e.Name == name || e.Group == name) {
				e.Enabled = body.Enabled
				found = true
			}
		}
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "操作失败: " + err.Error()})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "隧道不存在"})
		return
	}

	if !body.Enabled {
		d.client.removeProxyStatus(name)
	}
	log.Infof("隧道 %s 已%s，正在同步到服务端", name, map[bool]string{true: "启用", false: "停用"}[body.Enabled])
	d.client.Reload()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

/* ---------- 鉴权 ---------- */

// handlePing 无需登录的存活探测，返回固定标识。
// 桌面外壳据此区分「本机已有一个客户端实例」与「面板端口被其它软件占用」。
func (d *Dashboard) handlePing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"app": "tunnel-client", "version": Version})
}

// handleQuit 退出整个客户端进程。
// 桌面模式下没有控制台窗口也没有托盘图标，这是用户唯一的退出入口。
func (d *Dashboard) handleQuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	log.Infof("面板请求退出客户端")
	go func() {
		time.Sleep(300 * time.Millisecond) // 等 HTTP 响应写回
		d.client.Close()
		os.Exit(0)
	}()
}

func (d *Dashboard) checkAuth(user, pwd string) bool {
	cfg := d.client.Config()
	uok := subtle.ConstantTimeCompare([]byte(user), []byte(cfg.DashboardUser)) == 1
	pok := subtle.ConstantTimeCompare([]byte(pwd), []byte(cfg.DashboardPwd)) == 1
	return uok && pok
}

// FirstLaunchURL 只由首次创建配置的桌面进程调用。一次性口令留在 URL 片段，
// 不进入 HTTP 路径、凭据文件或日志。手动访问面板仍需密码。
func (d *Dashboard) FirstLaunchURL(addr *net.TCPAddr) (string, error) {
	if !addr.IP.IsLoopback() {
		return "", fmt.Errorf("首次启动仅支持本机面板")
	}
	ticket, err := util.SecureRandomToken(32)
	if err != nil {
		return "", err
	}
	d.sessMu.Lock()
	defer d.sessMu.Unlock()
	d.launchOrigin = "http://" + addr.String()
	d.launchTicket = ticket
	d.launchExpires = time.Now().Add(time.Minute)
	return d.launchOrigin + "/#launch=" + ticket, nil
}

func (d *Dashboard) consumeLaunchTicket(r *http.Request, ticket string) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return false
	}
	d.sessMu.Lock()
	defer d.sessMu.Unlock()
	if d.launchTicket == "" || !time.Now().Before(d.launchExpires) ||
		r.Header.Get("Origin") != d.launchOrigin || "http://"+r.Host != d.launchOrigin ||
		subtle.ConstantTimeCompare([]byte(ticket), []byte(d.launchTicket)) != 1 {
		return false
	}
	d.launchTicket = ""
	return true
}

func (d *Dashboard) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		User   string `json:"user"`
		Pwd    string `json:"pwd"`
		Launch string `json:"launch"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求体解析失败"})
		return
	}
	if body.Launch != "" {
		if !d.consumeLaunchTicket(r, body.Launch) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "首次启动链接无效或已过期，请使用本机面板密码登录"})
			return
		}
	} else if !d.checkAuth(body.User, body.Pwd) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "用户名或密码错误"})
		return
	}
	token, err := util.SecureRandomToken(16)
	if err != nil {
		log.Errorf("生成面板会话令牌失败: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成登录会话失败"})
		return
	}
	d.sessMu.Lock()
	d.launchTicket = ""
	d.sessions[token] = time.Now().Add(12 * time.Hour)
	d.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "tunnel_cli_sess",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Expires:  time.Now().Add(12 * time.Hour),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (d *Dashboard) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("tunnel_cli_sess"); err == nil {
		d.sessMu.Lock()
		delete(d.sessions, c.Value)
		d.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "tunnel_cli_sess", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (d *Dashboard) authorized(r *http.Request) bool {
	c, err := r.Cookie("tunnel_cli_sess")
	if err != nil {
		return false
	}
	d.sessMu.Lock()
	exp, ok := d.sessions[c.Value]
	d.sessMu.Unlock()
	return ok && time.Now().Before(exp)
}

func (d *Dashboard) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !d.authorized(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未登录或登录已过期"})
			return
		}
		h(w, r)
	}
}

/* ---------- API ---------- */

func (d *Dashboard) handleWireGuardCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	modes := []string{"app-proxy"}
	if wireguard.SupportsGlobalMode() {
		modes = append(modes, "global")
	}
	desktop, _ := systemproxy.Inspect()
	writeJSON(w, http.StatusOK, map[string]any{
		"platform":             runtime.GOOS,
		"needsElevation":       false,
		"globalNeedsElevation": wireguard.SupportsGlobalMode() && !hasAdminPrivileges(),
		"systemProxy":          desktop,
		"canElevate":           d.canElevate(),
		"supportedModes":       modes,
	})
}

func (d *Dashboard) handleWireGuardStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, d.client.WireGuardStatus())
}

func (d *Dashboard) handleWireGuardKeygen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	publicKey, err := d.client.GenerateWireGuardKey()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": publicKey})
}

func (d *Dashboard) handleWireGuardConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if err := d.client.ConnectWireGuard(r.Context()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, d.client.WireGuardStatus())
}

func (d *Dashboard) handleWireGuardDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if err := d.client.store.Update(func(cfg *config.ClientConfig) {
		cfg.WireGuardAutoConnect = false
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存断开状态失败: " + err.Error()})
		return
	}
	if err := d.client.DisconnectWireGuard(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, d.client.WireGuardStatus())
}

// 只取消还未取得设备身份的注册。已注册、正在等待审批的设备不能由此撤销。
func (d *Dashboard) handleCancelEnrollment(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "仅支持 POST"})
		return
	}
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "请从本机客户端操作"})
		return
	}
	canceled := false
	if err := d.client.store.Update(func(cfg *config.ClientConfig) {
		if cfg.WireGuardEnrollmentToken == "" || cfg.WireGuardDeviceToken != "" || cfg.WireGuardApprovalPending {
			return
		}
		cfg.WireGuardEnrollmentToken = ""
		cfg.WireGuardAutoConnect = false
		cfg.WireGuardEnabled = false
		if cfg.Token == "" && len(cfg.Proxies) == 0 && cfg.WireGuardServerKey == "" {
			// 首次注册时填入的地址和指纹不能沿用到下一个用途。
			defaults := config.DefaultClientConfig()
			cfg.ServerAddr, cfg.ServerPort = defaults.ServerAddr, defaults.ServerPort
			cfg.WireGuardServerFingerprint = ""
		}
		canceled = true
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "取消注册失败，无法保存配置"})
		return
	}
	if !canceled {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "注册状态已更新，请刷新页面查看"})
		return
	}
	d.client.NotifyReload()
	if err := d.client.DisconnectWireGuard(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "已停止注册，但断开 VPN 失败。请查看运行日志"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (d *Dashboard) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg := d.client.Config()
	st := d.client.Status()

	uptime := ""
	if st == StatusOnline {
		uptime = "已连接"
	}

	proxies := d.client.ProxyStatuses()
	online := 0
	var totalIn, totalOut uint64
	for _, p := range proxies {
		if p.Online {
			online++
		}
		totalIn += p.TrafficIn
		totalOut += p.TrafficOut
	}

	host, _ := os.Hostname()

	writeJSON(w, http.StatusOK, map[string]any{
		"version":       Version,
		"status":        st,
		"needsSetup":    needsSetup(cfg) && st != StatusOnline,
		"wireguardOnly": cfg.WireGuardOnly,
		"enrolled":      cfg.WireGuardDeviceToken != "",
		"lastError":     d.client.LastError(),
		"runId":         d.client.RunID(),
		"serverAddr":    net.JoinHostPort(cfg.ServerAddr, strconv.Itoa(cfg.ServerPort)),
		"hostname":      host,
		"uptime":        uptime,
		"proxyTotal":    len(proxies),
		"proxyOnline":   online,
		"trafficIn":     totalIn,
		"trafficOut":    totalOut,
	})
}

func (d *Dashboard) handleProxies(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"proxies": d.client.ProxyStatuses()})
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

func (d *Dashboard) handleReload(w http.ResponseWriter, r *http.Request) {
	d.client.Reload()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type clientSettingsInput struct {
	WireGuardServerFingerprint string              `json:"wireguardServerFingerprint"`
	ServerAddr                 string              `json:"serverAddr"`
	ServerPort                 int                 `json:"serverPort"`
	Token                      string              `json:"token"`
	DashboardPort              int                 `json:"dashboardPort"`
	DashboardUser              string              `json:"dashboardUser"`
	DashboardPwd               string              `json:"dashboardPwd"`
	LogLevel                   string              `json:"logLevel"`
	WireGuardEnabled           bool                `json:"wireguardEnabled"`
	WireGuardMode              string              `json:"wireguardMode"`
	ConfirmWindowsGlobal       bool                `json:"confirmWindowsGlobal"`
	WireGuardProxySOCKS5Addr   string              `json:"wireguardProxySocks5Addr"`
	WireGuardProxyHTTPAddr     string              `json:"wireguardProxyHttpAddr"`
	WireGuardProxyPolicy       *config.ProxyPolicy `json:"wireguardProxyPolicy"`
	ConfirmReplaceProxy        bool                `json:"confirmReplaceProxy"`
	WireGuardDNSServers        []string            `json:"wireguardDnsServers"`
	WireGuardKillSwitch        bool                `json:"wireguardKillSwitch"`
	WireGuardIPv6Policy        string              `json:"wireguardIpv6Policy"`
	WireGuardInterface         string              `json:"wireguardInterface"`
	WireGuardPrivateKeyPath    string              `json:"wireguardPrivateKeyPath"`
	WireGuardServerKey         string              `json:"wireguardServerKey"`
	WireGuardEndpoint          string              `json:"wireguardEndpoint"`
	WireGuardAllowedIPs        []string            `json:"wireguardAllowedIps"`
	WireGuardAddress4          string              `json:"wireguardAddress4"`
	WireGuardAddress6          string              `json:"wireguardAddress6"`
	WireGuardListenPort        int                 `json:"wireguardListenPort"`
	WireGuardKeepaliveSeconds  int                 `json:"wireguardKeepaliveSeconds"`
	WireGuardEnrollmentToken   string              `json:"wireguardEnrollmentToken"`
	WireGuardUserID            string              `json:"wireguardUserId"`
	WireGuardDeviceID          string              `json:"wireguardDeviceId"`
	WireGuardAutoConnect       bool                `json:"wireguardAutoConnect"`
}

func clientConnectionSettingsChanged(before, after config.ClientConfig) bool {
	if before.WireGuardServerFingerprint != after.WireGuardServerFingerprint ||
		before.ServerAddr != after.ServerAddr ||
		before.ServerPort != after.ServerPort ||
		before.Token != after.Token ||
		before.WireGuardEnabled != after.WireGuardEnabled ||
		before.WireGuardMode != after.WireGuardMode ||
		before.WireGuardWindowsGlobalConfirmed != after.WireGuardWindowsGlobalConfirmed ||
		before.WireGuardProxySOCKS5Addr != after.WireGuardProxySOCKS5Addr ||
		before.WireGuardProxyHTTPAddr != after.WireGuardProxyHTTPAddr ||
		before.WireGuardProxyPolicy != after.WireGuardProxyPolicy ||
		before.WireGuardKillSwitch != after.WireGuardKillSwitch ||
		before.WireGuardIPv6Policy != after.WireGuardIPv6Policy ||
		!slices.Equal(before.WireGuardDNSServers, after.WireGuardDNSServers) ||
		before.WireGuardInterface != after.WireGuardInterface ||
		before.WireGuardPrivateKeyPath != after.WireGuardPrivateKeyPath ||
		before.WireGuardServerKey != after.WireGuardServerKey ||
		before.WireGuardEndpoint != after.WireGuardEndpoint ||
		before.WireGuardAddress4 != after.WireGuardAddress4 ||
		before.WireGuardAddress6 != after.WireGuardAddress6 ||
		before.WireGuardListenPort != after.WireGuardListenPort ||
		before.WireGuardKeepaliveSeconds != after.WireGuardKeepaliveSeconds ||
		before.WireGuardEnrollmentToken != after.WireGuardEnrollmentToken ||
		before.WireGuardUserID != after.WireGuardUserID ||
		before.WireGuardDeviceID != after.WireGuardDeviceID ||
		before.WireGuardAutoConnect != after.WireGuardAutoConnect ||
		len(before.WireGuardAllowedIPs) != len(after.WireGuardAllowedIPs) {
		return true
	}
	for i := range before.WireGuardAllowedIPs {
		if before.WireGuardAllowedIPs[i] != after.WireGuardAllowedIPs[i] {
			return true
		}
	}
	return false
}

var errAlreadyEnrolled = errors.New("本机已在这台服务器注册。请留空邀请码，使用现有设备身份重新连接。")
var errInvalidTunnelDNS = errors.New("隧道 DNS 配置无效")

func normalizeTunnelDNS(values []string, mode, ipv6Policy string) ([]string, error) {
	if len(values) == 0 {
		return config.DefaultClientConfig().WireGuardDNSServers, nil
	}
	if len(values) > 4 {
		return nil, fmt.Errorf("%w，请最多填写 4 个地址", errInvalidTunnelDNS)
	}
	// 只有 Linux 全局模式显式启用 IPv6 隧道路由时才能使用 IPv6 DNS。
	allowIPv6 := runtime.GOOS == "linux" && strings.TrimSpace(mode) == "global" && wireguard.IPv6Policy(ipv6Policy) == wireguard.IPv6Tunnel
	servers := make([]string, 0, len(values))
	for i, raw := range values {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is4In6() {
			return nil, fmt.Errorf("%w，第 %d 项应为可用的 IP 地址", errInvalidTunnelDNS, i+1)
		}
		if !ip.Is4() && !allowIPv6 {
			return nil, fmt.Errorf("%w，当前代理模式和 IPv6 策略只支持 IPv4 地址", errInvalidTunnelDNS)
		}
		if ip.Is4() && (ip.As4()[0] == 0 || ip.As4()[0] >= 224) {
			return nil, fmt.Errorf("%w，第 %d 项属于保留网段", errInvalidTunnelDNS, i+1)
		}
		servers = append(servers, ip.String())
	}
	return servers, nil
}

// updateClientSettings 仅更新连接与面板设置，保留并发更新的隧道配置。
func updateClientSettings(store *config.Store[config.ClientConfig], baseline, incoming clientSettingsInput) (bool, error) {
	dnsChanged := incoming.WireGuardDNSServers != nil && !slices.Equal(incoming.WireGuardDNSServers, baseline.WireGuardDNSServers)
	needRestart := false
	var validationErr error
	invitation := strings.TrimSpace(incoming.WireGuardEnrollmentToken)
	updateInvitation := invitation != baseline.WireGuardEnrollmentToken && invitation != "********"
	err := store.Update(func(cfg *config.ClientConfig) {
		before := *cfg
		// 在 Store 锁内核对当前设备身份，避免并发完成注册后旧页面再覆盖凭证。
		var pin string
		if updateInvitation && invitation != "" {
			_, pin, _ = wireguard.ParseEnrollmentCode(invitation)
			if cfg.WireGuardDeviceToken != "" && (strings.EqualFold(cfg.WireGuardServerFingerprint, pin) ||
				(strings.EqualFold(cfg.ServerAddr, strings.TrimSpace(incoming.ServerAddr)) && cfg.ServerPort == incoming.ServerPort)) {
				validationErr = errAlreadyEnrolled
				return
			}
		}
		// 在锁内按合并后的模式和本机的 IPv6 策略校验，旧表单未编辑的 DNS 沿用最新值。
		mode := cfg.WireGuardMode
		if incoming.WireGuardMode != baseline.WireGuardMode {
			mode = strings.TrimSpace(incoming.WireGuardMode)
		}
		if dnsChanged || mode != cfg.WireGuardMode {
			servers := cfg.WireGuardDNSServers
			if dnsChanged {
				servers = incoming.WireGuardDNSServers
			}
			dns, err := normalizeTunnelDNS(servers, mode, cfg.WireGuardIPv6Policy)
			if err != nil {
				validationErr = err
				return
			}
			if dnsChanged {
				cfg.WireGuardDNSServers = dns
			}
		}
		cfg.WireGuardMode = mode
		if incoming.ServerAddr != baseline.ServerAddr {
			if serverAddr := strings.TrimSpace(incoming.ServerAddr); serverAddr != "" {
				cfg.ServerAddr = serverAddr
			}
		}
		if incoming.ServerPort != baseline.ServerPort {
			cfg.ServerPort = incoming.ServerPort
		}
		if incoming.Token != baseline.Token && incoming.Token != "********" && incoming.Token != "" {
			cfg.Token = incoming.Token
		}
		// 仅传统令牌客户端允许手工绑定，不覆盖并发完成注册的设备指纹。
		if incoming.WireGuardServerFingerprint != "" && incoming.WireGuardServerFingerprint != baseline.WireGuardServerFingerprint &&
			cfg.WireGuardDeviceToken == "" && cfg.WireGuardEnrollmentToken == "" {
			cfg.WireGuardServerFingerprint = incoming.WireGuardServerFingerprint
		}
		if incoming.DashboardPort != baseline.DashboardPort {
			cfg.DashboardPort = incoming.DashboardPort
		}
		if incoming.DashboardUser != baseline.DashboardUser {
			cfg.DashboardUser = strings.TrimSpace(incoming.DashboardUser)
		}
		if incoming.DashboardPwd != baseline.DashboardPwd && incoming.DashboardPwd != "********" && incoming.DashboardPwd != "" {
			cfg.DashboardPwd = incoming.DashboardPwd
		}
		if incoming.LogLevel != baseline.LogLevel {
			cfg.LogLevel = incoming.LogLevel
		}
		if incoming.WireGuardEnabled != baseline.WireGuardEnabled {
			cfg.WireGuardEnabled = incoming.WireGuardEnabled
		}
		if incoming.WireGuardProxySOCKS5Addr != baseline.WireGuardProxySOCKS5Addr && strings.TrimSpace(incoming.WireGuardProxySOCKS5Addr) != "" {
			cfg.WireGuardProxySOCKS5Addr = strings.TrimSpace(incoming.WireGuardProxySOCKS5Addr)
		}
		if incoming.WireGuardProxyHTTPAddr != baseline.WireGuardProxyHTTPAddr && strings.TrimSpace(incoming.WireGuardProxyHTTPAddr) != "" {
			cfg.WireGuardProxyHTTPAddr = strings.TrimSpace(incoming.WireGuardProxyHTTPAddr)
		}
		if policy := incoming.WireGuardProxyPolicy; policy != nil && (baseline.WireGuardProxyPolicy == nil || *baseline.WireGuardProxyPolicy != *policy) {
			cfg.WireGuardProxyPolicy = *policy
		}
		if cfg.WireGuardProxyPolicy != before.WireGuardProxyPolicy ||
			cfg.WireGuardProxyHTTPAddr != before.WireGuardProxyHTTPAddr ||
			cfg.WireGuardProxySOCKS5Addr != before.WireGuardProxySOCKS5Addr {
			if _, e := validateProxySettings(*cfg); e != nil {
				*cfg = before
				validationErr = e
				return
			}
		}
		if incoming.WireGuardInterface != baseline.WireGuardInterface {
			cfg.WireGuardInterface = strings.TrimSpace(incoming.WireGuardInterface)
		}
		if incoming.WireGuardPrivateKeyPath != baseline.WireGuardPrivateKeyPath && strings.TrimSpace(incoming.WireGuardPrivateKeyPath) != "" {
			cfg.WireGuardPrivateKeyPath = strings.TrimSpace(incoming.WireGuardPrivateKeyPath)
		}
		if incoming.WireGuardServerKey != baseline.WireGuardServerKey {
			cfg.WireGuardServerKey = strings.TrimSpace(incoming.WireGuardServerKey)
		}
		if incoming.WireGuardEndpoint != baseline.WireGuardEndpoint {
			cfg.WireGuardEndpoint = strings.TrimSpace(incoming.WireGuardEndpoint)
		}
		if incoming.WireGuardAllowedIPs != nil && !slices.Equal(incoming.WireGuardAllowedIPs, baseline.WireGuardAllowedIPs) {
			cfg.WireGuardAllowedIPs = append([]string(nil), incoming.WireGuardAllowedIPs...)
		}
		if incoming.WireGuardAddress4 != baseline.WireGuardAddress4 {
			cfg.WireGuardAddress4 = strings.TrimSpace(incoming.WireGuardAddress4)
		}
		if incoming.WireGuardAddress6 != baseline.WireGuardAddress6 {
			cfg.WireGuardAddress6 = strings.TrimSpace(incoming.WireGuardAddress6)
		}
		if incoming.WireGuardListenPort != baseline.WireGuardListenPort {
			cfg.WireGuardListenPort = incoming.WireGuardListenPort
		}
		if incoming.WireGuardKeepaliveSeconds != baseline.WireGuardKeepaliveSeconds {
			cfg.WireGuardKeepaliveSeconds = incoming.WireGuardKeepaliveSeconds
		}
		if updateInvitation {
			cfg.WireGuardEnrollmentToken = invitation
			if cfg.WireGuardEnrollmentToken != "" {
				// 邀请已经过面板校验，沿用其中的指纹，清除上一台设备的授权状态。
				if before.WireGuardDeviceToken != "" {
					// 切换服务器时，等待新服务器下发配置；旧设备信息不能被再次上报。
					cfg.WireGuardUserID = ""
					cfg.WireGuardDeviceID = ""
					cfg.WireGuardServerKey = ""
					cfg.WireGuardEndpoint = ""
					cfg.WireGuardAllowedIPs = nil
					cfg.WireGuardAddress4 = ""
					cfg.WireGuardAddress6 = ""
				}
				cfg.WireGuardDeviceToken = ""
				cfg.WireGuardServerFingerprint = pin
				cfg.WireGuardOnly = false
				cfg.WireGuardApprovalPending = false
			}
		}
		if incoming.WireGuardUserID != baseline.WireGuardUserID {
			cfg.WireGuardUserID = strings.TrimSpace(incoming.WireGuardUserID)
		}
		if incoming.WireGuardDeviceID != baseline.WireGuardDeviceID {
			cfg.WireGuardDeviceID = strings.TrimSpace(incoming.WireGuardDeviceID)
		}
		if incoming.WireGuardAutoConnect != baseline.WireGuardAutoConnect {
			cfg.WireGuardAutoConnect = incoming.WireGuardAutoConnect
		}
		// Windows 的控制端和隧道端点经原出口直连，不能同时作为隧道 DNS。
		// 域名解析后的地址仍由网络后端在建立会话时核对。
		if runtime.GOOS == "windows" && mode == "global" &&
			(dnsChanged || before.WireGuardMode != mode || cfg.WireGuardEndpoint != before.WireGuardEndpoint || cfg.ServerAddr != before.ServerAddr) {
			control, _ := netip.ParseAddr(cfg.ServerAddr)
			endpoint, _ := netip.ParseAddrPort(cfg.WireGuardEndpoint)
			for _, value := range cfg.WireGuardDNSServers {
				if ip, err := netip.ParseAddr(value); err == nil && (ip == control.Unmap() || ip == endpoint.Addr().Unmap()) {
					*cfg = before
					validationErr = fmt.Errorf("%w，请使用控制地址和 VPN 端点以外的地址", errInvalidTunnelDNS)
					return
				}
			}
		}
		if cfg.WireGuardMode != "global" || !cfg.WireGuardEnabled {
			cfg.WireGuardWindowsGlobalConfirmed = false
		} else if runtime.GOOS == "windows" && incoming.ConfirmWindowsGlobal && incoming.WireGuardMode == "global" {
			cfg.WireGuardWindowsGlobalConfirmed = true
		}
		needRestart = cfg.DashboardPort != before.DashboardPort
	})
	if validationErr != nil {
		return false, validationErr
	}
	return needRestart, err
}

func (d *Dashboard) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := d.client.Config()
		view := struct {
			config.ClientConfig
			Proxies                     []*msg.ProxyConf `json:"proxies"`
			WireGuardDeviceTokenPresent bool             `json:"wireguardDeviceTokenPresent"`
		}{ClientConfig: cfg, Proxies: cfg.Proxies, WireGuardDeviceTokenPresent: cfg.WireGuardDeviceToken != ""}
		if view.Token != "" {
			view.Token = "********"
		}
		if view.DashboardPwd != "" {
			view.DashboardPwd = "********"
		}
		// 设备凭证和待消费的邀请码都不能通过配置读取接口取回。
		view.WireGuardDeviceToken = ""
		if view.WireGuardEnrollmentToken != "" {
			view.WireGuardEnrollmentToken = "********"
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, view)

	case http.MethodPost:
		if err := http.NewCrossOriginProtection().Check(r); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "请从本机客户端操作"})
			return
		}
		var raw json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "配置解析失败: " + err.Error()})
			return
		}
		var request struct {
			Baseline *clientSettingsInput `json:"baseline"`
			Config   *clientSettingsInput `json:"config"`
		}
		if err := json.Unmarshal(raw, &request); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "配置解析失败: " + err.Error()})
			return
		}
		current := d.client.Config()
		baseline := clientSettingsInput{
			WireGuardServerFingerprint: current.WireGuardServerFingerprint,
			ServerAddr:                 current.ServerAddr, ServerPort: current.ServerPort,
			Token: current.Token, DashboardPort: current.DashboardPort,
			DashboardUser: current.DashboardUser, DashboardPwd: current.DashboardPwd,
			LogLevel:                  current.LogLevel,
			WireGuardEnabled:          current.WireGuardEnabled,
			WireGuardMode:             current.WireGuardMode,
			WireGuardProxyHTTPAddr:    current.WireGuardProxyHTTPAddr,
			WireGuardProxySOCKS5Addr:  current.WireGuardProxySOCKS5Addr,
			WireGuardProxyPolicy:      &current.WireGuardProxyPolicy,
			WireGuardDNSServers:       current.WireGuardDNSServers,
			WireGuardInterface:        current.WireGuardInterface,
			WireGuardPrivateKeyPath:   current.WireGuardPrivateKeyPath,
			WireGuardServerKey:        current.WireGuardServerKey,
			WireGuardEndpoint:         current.WireGuardEndpoint,
			WireGuardAllowedIPs:       append([]string(nil), current.WireGuardAllowedIPs...),
			WireGuardAddress4:         current.WireGuardAddress4,
			WireGuardAddress6:         current.WireGuardAddress6,
			WireGuardListenPort:       current.WireGuardListenPort,
			WireGuardKeepaliveSeconds: current.WireGuardKeepaliveSeconds,
			WireGuardEnrollmentToken:  current.WireGuardEnrollmentToken,
			WireGuardUserID:           current.WireGuardUserID,
			WireGuardDeviceID:         current.WireGuardDeviceID,
			WireGuardAutoConnect:      current.WireGuardAutoConnect,
		}
		var incoming clientSettingsInput
		if request.Config != nil {
			incoming = *request.Config
			if request.Baseline != nil {
				baseline = *request.Baseline
			}
		} else if err := json.Unmarshal(raw, &incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "配置解析失败: " + err.Error()})
			return
		}
		if pin := strings.ToLower(strings.TrimSpace(incoming.WireGuardServerFingerprint)); pin != "" && pin != baseline.WireGuardServerFingerprint {
			if _, err := hex.DecodeString(pin); len(pin) != 64 || err != nil || current.WireGuardDeviceToken != "" || current.WireGuardEnrollmentToken != "" {
				writeJSON(w, 400, map[string]string{"error": "指纹格式无效或已由邀请码绑定。已注册设备请在新版客户端配置中单独验证并更新指纹。"})
				return
			}
			incoming.WireGuardServerFingerprint = pin
		} else {
			incoming.WireGuardServerFingerprint = baseline.WireGuardServerFingerprint
		}
		invitation := strings.TrimSpace(incoming.WireGuardEnrollmentToken)
		if invitation != "" && invitation != "********" && invitation != baseline.WireGuardEnrollmentToken {
			_, pin, err := wireguard.ParseEnrollmentCode(invitation)
			if err != nil || pin == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请输入管理员提供的完整 wg1. 邀请码"})
				return
			}
			if current.Token != "" && (pin != current.WireGuardServerFingerprint ||
				strings.TrimSpace(incoming.ServerAddr) != current.ServerAddr || incoming.ServerPort != current.ServerPort) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "本机已有发布令牌，请先核对同一台服务器的地址和连接指纹"})
				return
			}
		}
		if incoming.ServerPort <= 0 || incoming.ServerPort > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "服务端端口非法"})
			return
		}
		if incoming.DashboardPort <= 0 || incoming.DashboardPort > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "面板端口非法"})
			return
		}
		if strings.TrimSpace(incoming.DashboardUser) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "面板用户名不能为空"})
			return
		}

		// 只更新面板管理的连接设置，不把快照中的 Proxies 整体 Set 回去。
		// 这样并发保存隧道时，配置更新不会覆盖刚写入的隧道列表。
		before := d.client.Config()
		needRestart, err := updateClientSettings(d.client.store, baseline, incoming)
		if errors.Is(err, errInvalidTunnelDNS) || errors.Is(err, errProxySettings) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if errors.Is(err, errAlreadyEnrolled) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存失败: " + err.Error()})
			return
		}
		after := d.client.Config()
		if incoming.ConfirmReplaceProxy && incoming.WireGuardProxyPolicy != nil && incoming.WireGuardMode == "app-proxy" &&
			after.WireGuardEnabled && after.WireGuardMode == "app-proxy" && after.WireGuardProxyPolicy.System != "" &&
			after.WireGuardProxyPolicy == *incoming.WireGuardProxyPolicy && incoming.WireGuardProxyHTTPAddr == after.WireGuardProxyHTTPAddr {
			d.client.wireguardMu.Lock()
			d.client.proxyConsent = &proxyConsent{mode: after.WireGuardProxyPolicy.System, target: after.WireGuardProxyHTTPAddr, until: time.Now().Add(time.Minute)}
			d.client.wireguardMu.Unlock()
		}
		access := after
		if addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok {
			access.DashboardPort = addr.Port
		}
		if err := WriteDashboardAccessInfo(access); err != nil {
			log.Warnf("更新本地面板登录信息失败: %v", err)
		}
		needReconnect := clientConnectionSettingsChanged(before, after)
		controlSettingsChanged := before.ServerAddr != after.ServerAddr ||
			before.WireGuardServerFingerprint != after.WireGuardServerFingerprint ||
			before.ServerPort != after.ServerPort || before.Token != after.Token
		shouldDisconnectWireGuard := (before.WireGuardEnabled && !after.WireGuardEnabled) ||
			(before.WireGuardAutoConnect && !after.WireGuardAutoConnect) ||
			(before.WireGuardDeviceToken != "" && after.WireGuardEnrollmentToken != "")
		if shouldDisconnectWireGuard {
			if err := d.client.DisconnectWireGuard(context.Background()); err != nil {
				log.Warnf("配置更新后断开 WireGuard 失败: %v", err)
			}
		}
		if (needReconnect && !shouldDisconnectWireGuard) || controlSettingsChanged {
			d.client.NotifyReload()
		}
		log.SetLevel(log.ParseLevel(after.LogLevel))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "needRestart": needRestart, "reconnecting": needReconnect,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

// validateProxies 校验隧道列表：名称唯一、端口合法、类型受支持。
func validateProxies(list []*msg.ProxyConf) error {
	names := make(map[string]bool)
	for i, p := range list {
		if p == nil {
			return fmt.Errorf("第 %d 条隧道为空", i+1)
		}
		t := strings.ToLower(strings.TrimSpace(p.Type))
		if t != "tcp" && t != "udp" && t != "http" && t != "https" {
			return fmt.Errorf("隧道「%s」类型 %q 不支持，仅支持 tcp/udp/http/https", p.Name, p.Type)
		}
		if p.LocalPort <= 0 || p.LocalPort > 65535 {
			return fmt.Errorf("隧道「%s」的内网端口非法（1-65535）", p.Name)
		}
		if p.RemotePort != 0 && (p.RemotePort < 0 || p.RemotePort > 65535) {
			return fmt.Errorf("隧道「%s」的远端端口非法", p.Name)
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return fmt.Errorf("第 %d 条隧道名称不能为空", i+1)
		}
		if names[name] {
			return fmt.Errorf("隧道名称 %q 重复", name)
		}
		names[name] = true
	}
	return nil
}

// normalizeProxies 规整隧道字段默认值。
func normalizeProxies(list []*msg.ProxyConf) []*msg.ProxyConf {
	out := make([]*msg.ProxyConf, 0, len(list))
	for _, p := range list {
		if p == nil {
			continue
		}
		p.Type = strings.ToLower(strings.TrimSpace(p.Type))
		p.Name = strings.TrimSpace(p.Name)
		if p.LocalIP == "" {
			p.LocalIP = "127.0.0.1"
		}
		out = append(out, p)
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ConfigDir 返回客户端配置与日志的存放目录（供 cmd 层使用）。
//
// macOS 上可执行文件位于 .app 包内，包内不应写文件（且会破坏签名），
// 因此改用 ~/Library/Application Support；Windows 沿用「绿色版」习惯放在 exe 旁边。
// WriteDashboardAccessInfo writes the local dashboard login details to the user data directory.
func WriteDashboardAccessInfo(cfg config.ClientConfig) error {
	if strings.TrimSpace(cfg.DashboardPwd) == "" {
		return nil
	}
	dir := ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create client data directory: %w", err)
	}
	port := cfg.DashboardPort
	if port <= 0 {
		port = 7400
	}
	content := fmt.Sprintf(
		"Tunnel Client local dashboard\nURL: http://127.0.0.1:%d\nUsername: %s\nPassword: %s\n\nKeep this file private. The dashboard only listens on loopback.\n",
		port, cfg.DashboardUser, cfg.DashboardPwd,
	)
	path := filepath.Join(dir, "dashboard-access.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return fmt.Errorf("write dashboard access information: %w", err)
	}
	return nil
}

func ConfigDir() string {
	if dir := os.Getenv("TUNNEL_HOME"); dir != "" {
		return dir
	}
	if runtime.GOOS == "darwin" {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, "Library", "Application Support", "TunnelClient")
		}
	}
	if base, err := os.UserConfigDir(); err == nil && base != "" {
		return filepath.Join(base, "TunnelClient")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "TunnelClient")
	}
	return "."
}
