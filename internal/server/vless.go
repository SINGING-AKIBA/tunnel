package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"tunnel/internal/config"
	"tunnel/internal/log"
	"tunnel/internal/util"
)

type vlessNodeSaveRequest struct {
	OriginalName string           `json:"originalName"`
	Node         config.VLESSNode `json:"node"`
}

type vlessNodeView struct {
	config.VLESSNode
	ShareLink string `json:"shareLink"`
}

type vlessProxyOption struct {
	Name       string `json:"name"`
	ClientHost string `json:"clientHost"`
	RemoteAddr string `json:"remoteAddr"`
	RemotePort int    `json:"remotePort"`
}

// handleVLESSNodes 返回订阅节点、可关联的固定端口 VLESS 隧道和订阅地址。
func (d *Dashboard) handleVLESSNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}

	cfg := d.server.Config()
	nodes := make([]vlessNodeView, 0, len(cfg.VLESSNodes))
	for _, node := range cfg.VLESSNodes {
		link, err := buildVLESSShareLink(node)
		if err != nil {
			log.Warnf("VLESS 节点 %q 配置无效，暂不生成分享链接: %v", node.Name, err)
		}
		nodes = append(nodes, vlessNodeView{VLESSNode: node, ShareLink: link})
	}

	subscriptionURL := ""
	if cfg.VLESSSubscriptionToken != "" {
		subscriptionURL = buildVLESSSubscriptionURL(r, cfg.VLESSSubscriptionToken)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":           nodes,
		"proxies":         d.availableVLESSProxies(),
		"subscriptionUrl": subscriptionURL,
	})
}

// availableVLESSProxies 只列出已在线、使用 VLESS + REALITY TCP 模板且配置了固定远端端口的隧道。
func (d *Dashboard) availableVLESSProxies() []vlessProxyOption {
	out := make([]vlessProxyOption, 0)
	for _, ctl := range d.server.Hub().All() {
		clientHost := ""
		if ctl.info != nil {
			clientHost = ctl.info.Hostname
		}
		for _, proxy := range ctl.Proxies() {
			conf := proxy.Conf()
			if conf == nil || conf.AppProtocol != "vless-reality-tcp" ||
				!strings.EqualFold(conf.Type, "tcp") ||
				conf.RemotePort < 1 || conf.RemotePort > 65535 ||
				proxy.RemotePort() < 1 || proxy.RemotePort() > 65535 ||
				conf.RemotePort != proxy.RemotePort() {
				continue
			}
			out = append(out, vlessProxyOption{
				Name:       proxy.Name(),
				ClientHost: clientHost,
				RemoteAddr: proxy.RemoteAddr(),
				RemotePort: proxy.RemotePort(),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RemotePort == out[j].RemotePort {
			return out[i].Name < out[j].Name
		}
		return out[i].RemotePort < out[j].RemotePort
	})
	return out
}

func (d *Dashboard) hasVLESSProxy(remotePort int) bool {
	for _, proxy := range d.availableVLESSProxies() {
		if proxy.RemotePort == remotePort {
			return true
		}
	}
	return false
}

// handleVLESSNodeSave 新增或更新 VLESS + REALITY 节点。
func (d *Dashboard) handleVLESSNodeSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var request vlessNodeSaveRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "VLESS 节点配置解析失败: " + err.Error()})
		return
	}

	node := request.Node
	node.Name = strings.TrimSpace(node.Name)
	node.ServerAddress = strings.TrimSpace(node.ServerAddress)
	node.UUID = strings.ToLower(strings.TrimSpace(node.UUID))
	node.ServerName = strings.TrimSpace(node.ServerName)
	node.PublicKey = strings.TrimSpace(node.PublicKey)
	node.ShortID = strings.ToLower(strings.TrimSpace(node.ShortID))
	node.Fingerprint = strings.ToLower(strings.TrimSpace(node.Fingerprint))
	node.Flow = strings.TrimSpace(node.Flow)
	node.SpiderX = strings.TrimSpace(node.SpiderX)
	if node.Fingerprint == "" {
		node.Fingerprint = "chrome"
	}
	if err := validateVLESSNode(node); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if !d.hasVLESSProxy(node.RemotePort) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("远端 TCP 端口 %d 没有对应的在线 VLESS + REALITY 固定端口隧道", node.RemotePort),
		})
		return
	}

	current := d.server.Config()
	newToken := current.VLESSSubscriptionToken
	if newToken == "" {
		var err error
		newToken, err = util.SecureRandomToken(32)
		if err != nil {
			log.Errorf("生成 VLESS 订阅令牌失败: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成订阅令牌失败"})
			return
		}
	}

	var updateErr error
	err := d.server.store.Update(func(cfg *config.ServerConfig) {
		idx := -1
		if request.OriginalName != "" {
			for i := range cfg.VLESSNodes {
				if cfg.VLESSNodes[i].Name == request.OriginalName {
					idx = i
					break
				}
			}
			if idx < 0 {
				updateErr = fmt.Errorf("要编辑的 VLESS 节点 %q 不存在", request.OriginalName)
				return
			}
		}
		for i := range cfg.VLESSNodes {
			if i != idx && cfg.VLESSNodes[i].Name == node.Name {
				updateErr = fmt.Errorf("VLESS 节点名称 %q 已存在", node.Name)
				return
			}
		}
		if idx >= 0 {
			cfg.VLESSNodes[idx] = node
		} else {
			cfg.VLESSNodes = append(cfg.VLESSNodes, node)
		}
		if cfg.VLESSSubscriptionToken == "" {
			cfg.VLESSSubscriptionToken = newToken
		}
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存 VLESS 节点失败: " + err.Error()})
		return
	}
	if updateErr != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": updateErr.Error()})
		return
	}

	log.Infof("VLESS + REALITY 节点 %s 已保存（远端 TCP 端口 %d）", node.Name, node.RemotePort)
	cfg := d.server.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"subscriptionUrl": buildVLESSSubscriptionURL(r, cfg.VLESSSubscriptionToken),
	})
}

// handleVLESSNodeDelete 删除节点；删除最后一个节点时同时撤销订阅令牌。
func (d *Dashboard) handleVLESSNodeDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 VLESS 节点名称"})
		return
	}

	found := false
	err := d.server.store.Update(func(cfg *config.ServerConfig) {
		kept := make([]config.VLESSNode, 0, len(cfg.VLESSNodes))
		for _, node := range cfg.VLESSNodes {
			if node.Name == name {
				found = true
				continue
			}
			kept = append(kept, node)
		}
		cfg.VLESSNodes = kept
		if len(cfg.VLESSNodes) == 0 {
			cfg.VLESSSubscriptionToken = ""
		}
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "删除 VLESS 节点失败: " + err.Error()})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "VLESS 节点不存在"})
		return
	}
	log.Infof("VLESS + REALITY 节点 %s 已删除", name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleVLESSSubscriptionRotate 轮换订阅令牌，旧订阅 URL 立即失效。
func (d *Dashboard) handleVLESSSubscriptionRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	token, err := util.SecureRandomToken(32)
	if err != nil {
		log.Errorf("轮换 VLESS 订阅令牌失败: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成订阅令牌失败"})
		return
	}
	updated := false
	if err := d.server.store.Update(func(cfg *config.ServerConfig) {
		if len(cfg.VLESSNodes) == 0 {
			return
		}
		cfg.VLESSSubscriptionToken = token
		updated = true
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存订阅令牌失败: " + err.Error()})
		return
	}
	if !updated {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请先添加至少一个 VLESS 节点"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"subscriptionUrl": buildVLESSSubscriptionURL(r, token),
	})
}

// handleVLESSUUID 生成 RFC 4122 UUID v4，避免在浏览器端使用非安全随机数。
func (d *Dashboard) handleVLESSUUID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		log.Errorf("生成 VLESS UUID 失败: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成 UUID 失败"})
		return
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	uuid := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
	writeJSON(w, http.StatusOK, map[string]any{"uuid": uuid})
}

// handleVLESSSubscription 是 v2rayN 可直接拉取的 Base64 订阅端点；使用独立高熵令牌鉴权。
func (d *Dashboard) handleVLESSSubscription(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/sub/vless/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	cfg := d.server.Config()
	if cfg.VLESSSubscriptionToken == "" ||
		subtle.ConstantTimeCompare([]byte(token), []byte(cfg.VLESSSubscriptionToken)) != 1 {
		http.NotFound(w, r)
		return
	}

	links := make([]string, 0, len(cfg.VLESSNodes))
	for _, node := range cfg.VLESSNodes {
		if !node.Enabled {
			continue
		}
		link, err := buildVLESSShareLink(node)
		if err != nil {
			log.Warnf("VLESS 订阅节点 %q 配置无效，拒绝生成订阅: %v", node.Name, err)
			http.Error(w, "subscription configuration invalid", http.StatusInternalServerError)
			return
		}
		links = append(links, link)
	}
	if len(links) == 0 {
		http.NotFound(w, r)
		return
	}

	body := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n") + "\n"))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func buildVLESSSubscriptionURL(r *http.Request, token string) string {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	scheme := "http"
	if requestUsesHTTPS(r) {
		scheme = "https"
	} else if proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])); proto == "http" {
		scheme = proto
	}
	return scheme + "://" + host + "/sub/vless/" + url.PathEscape(token)
}

func buildVLESSShareLink(node config.VLESSNode) (string, error) {
	if err := validateVLESSNode(node); err != nil {
		return "", err
	}
	query := url.Values{}
	query.Set("encryption", "none")
	query.Set("security", "reality")
	query.Set("sni", node.ServerName)
	query.Set("fp", node.Fingerprint)
	query.Set("pbk", node.PublicKey)
	query.Set("type", "tcp")
	if node.ShortID != "" {
		query.Set("sid", node.ShortID)
	}
	if node.Flow != "" {
		query.Set("flow", node.Flow)
	}
	if node.SpiderX != "" {
		query.Set("spx", node.SpiderX)
	}
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(node.UUID),
		Host:     net.JoinHostPort(node.ServerAddress, strconv.Itoa(node.RemotePort)),
		RawQuery: query.Encode(),
		Fragment: node.Name,
	}
	return u.String(), nil
}

func validateVLESSNode(node config.VLESSNode) error {
	if node.Name == "" || len(node.Name) > 64 || strings.ContainsAny(node.Name, "\r\n\x00") {
		return fmt.Errorf("节点名称不能为空且不能超过 64 个字符")
	}
	if !validVLESSHost(node.ServerAddress) {
		return fmt.Errorf("节点地址必须是 IP 或域名，不能包含协议、端口或路径")
	}
	if node.RemotePort < 1 || node.RemotePort > 65535 {
		return fmt.Errorf("远端 TCP 端口必须是 1-65535 的固定端口，请先选择在线的 VLESS + REALITY TCP 隧道")
	}
	if !validVLESSUUID(node.UUID) {
		return fmt.Errorf("UUID 格式非法，请使用标准 UUID")
	}
	if !validVLESSHost(node.ServerName) {
		return fmt.Errorf("REALITY SNI 必须是有效的 IP 或域名")
	}
	if !validRealityPublicKey(node.PublicKey) {
		return fmt.Errorf("REALITY Public Key 必须是 32 字节的 Base64URL 公钥")
	}
	if len(node.ShortID) > 16 || len(node.ShortID)%2 != 0 {
		return fmt.Errorf("REALITY Short ID 必须是最多 16 位的偶数长度十六进制字符串")
	}
	if node.ShortID != "" {
		if _, err := hex.DecodeString(node.ShortID); err != nil {
			return fmt.Errorf("REALITY Short ID 必须是十六进制字符串")
		}
	}
	if node.Flow != "" && node.Flow != "xtls-rprx-vision" {
		return fmt.Errorf("当前仅支持空 Flow 或 xtls-rprx-vision")
	}
	if node.Fingerprint != "chrome" && node.Fingerprint != "firefox" &&
		node.Fingerprint != "safari" && node.Fingerprint != "edge" &&
		node.Fingerprint != "randomized" && node.Fingerprint != "ios" &&
		node.Fingerprint != "android" {
		return fmt.Errorf("Fingerprint 不受支持")
	}
	if len(node.SpiderX) > 256 || strings.ContainsAny(node.SpiderX, "\r\n\x00") {
		return fmt.Errorf("SpiderX 长度不能超过 256 且不能包含控制字符")
	}
	return nil
}

func validVLESSUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	compact := strings.ReplaceAll(value, "-", "")
	decoded, err := hex.DecodeString(compact)
	return err == nil && len(decoded) == 16
}

func validVLESSHost(value string) bool {
	if value == "" || len(value) > 253 || strings.TrimSpace(value) != value {
		return false
	}
	// IPv6 地址包含冒号，必须在域名字符校验前识别。
	if net.ParseIP(value) != nil {
		return true
	}
	if strings.ContainsAny(value, "/?#@:"+`\`+" \t\r\n") {
		return false
	}
	value = strings.TrimSuffix(value, ".")
	if value == "" {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') &&
				(ch < '0' || ch > '9') && ch != '-' {
				return false
			}
		}
	}
	return true
}

func validRealityPublicKey(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(value)
	}
	return err == nil && len(decoded) == 32
}

// requestUsesHTTPS recognizes direct TLS and a trusted reverse proxy's forwarded scheme.
func requestUsesHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(proto, "https")
}
