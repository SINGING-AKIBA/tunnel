package server

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	"tunnel/internal/config"
)

// 独立表单只读写公网入口字段。普通配置页和旧客户端均不会覆盖这些设置。
type mcpSettings struct {
	PublicURL string `json:"mcpPublicURL"`
	ProxyPort int    `json:"mcpProxyPort"`
	CertPath  string `json:"mcpTLSCertPath"`
	KeyPath   string `json:"mcpTLSKeyPath"`
}

func mcpSettingsOf(cfg config.ServerConfig) mcpSettings {
	return mcpSettings{cfg.MCPPublicURL, cfg.MCPProxyPort, cfg.MCPTLSCertPath, cfg.MCPTLSKeyPath}
}

type mcpStatus struct {
	Config      mcpSettings `json:"config"`
	Listening   string      `json:"listening,omitempty"`
	Fingerprint string      `json:"controlFingerprint,omitempty"`
	Failure     string      `json:"failure,omitempty"`
}

func (s *Server) mcpStatusLocked() mcpStatus {
	status := mcpStatus{Config: mcpSettingsOf(s.Config())}
	if ep := s.mcp.active.Load(); ep != nil {
		status.Listening = ep.addr
		status.Fingerprint = s.ControlTLSFingerprint()
	}
	if s.mcp.failure != nil {
		status.Failure = s.mcp.failure.Error()
	}
	return status
}

func (d *Dashboard) handleMCPConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s := d.server
	if r.Method == http.MethodGet {
		s.mcp.mu.Lock()
		status := s.mcpStatusLocked()
		s.mcp.mu.Unlock()
		writeJSON(w, http.StatusOK, status)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, 405, map[string]string{"error": "仅支持 GET 和 POST"})
		return
	}
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		writeJSON(w, 403, map[string]string{"error": "请从本机或受信任的服务端面板操作"})
		return
	}
	if kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); kind != "application/json" {
		writeJSON(w, 415, map[string]string{"error": "请使用 JSON 提交设置"})
		return
	}
	var request struct {
		Baseline *mcpSettings `json:"baseline"`
		Config   *mcpSettings `json:"config"`
		Enabled  *bool        `json:"enabled"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF || request.Config == nil || request.Baseline == nil || request.Enabled == nil {
		writeJSON(w, 400, map[string]string{"error": "请求不完整，请重新载入公网 MCP 配置"})
		return
	}
	s.mcp.mu.Lock()
	cfg := s.Config()
	if *request.Baseline != mcpSettingsOf(cfg) {
		s.mcp.mu.Unlock()
		writeJSON(w, 409, map[string]string{"error": "配置已被其他管理员修改，请重新载入后再保存"})
		return
	}
	next := *request.Config
	if !*request.Enabled {
		next = mcpSettings{}
	}
	cfg.MCPPublicURL = strings.TrimSpace(next.PublicURL)
	cfg.MCPProxyPort = next.ProxyPort
	cfg.MCPTLSCertPath = strings.TrimSpace(next.CertPath)
	cfg.MCPTLSKeyPath = strings.TrimSpace(next.KeyPath)
	if *request.Enabled && cfg.MCPPublicURL == "" {
		s.mcp.mu.Unlock()
		writeJSON(w, 400, map[string]string{"error": "请填写公网 MCP 地址"})
		return
	}
	err := s.applyMCPLocked(cfg, true)
	status := s.mcpStatusLocked()
	s.mcp.mu.Unlock()
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, status)
}
