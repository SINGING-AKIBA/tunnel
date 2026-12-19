package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"tunnel/internal/diagnostics"
	"tunnel/internal/msg"
	"tunnel/internal/util"
)

type diagnosticStatus struct {
	diagnostics.Status
	MCPURL      string `json:"mcpURL,omitempty"`
	Unavailable string `json:"unavailable,omitempty"`
}

func (c *Client) diagnosticStatus() diagnosticStatus {
	st := diagnosticStatus{Status: c.diagnostics.Status()}
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, secure := c.conn.(*tls.Conn)
	switch {
	case c.status != StatusOnline || c.conn == nil:
		st.Unavailable = "请先连接公网 Tunnel 服务端。"
	case !secure:
		st.Unavailable = "当前控制连接未加密。请在「客户端配置」中填入服务端提供的控制连接 TLS 指纹，保存并重连。"
	case c.mcpURL == "":
		st.Unavailable = "请管理员在「服务端配置 → 公网 MCP」中开启接入，并确认这台设备已获批准。"
	default:
		st.MCPURL = c.mcpURL
	}
	return st
}

// 仅在面板主动确认后发送凭据摘要。服务端确认绑定后才交付凭据。
func (c *Client) startPublic(ctx context.Context) (string, error) {
	c.workerMu.Lock()
	parent := c.sessionCtx
	c.mu.RLock()
	conn, url, runID := c.conn, c.mcpURL, c.runID
	c.mu.RUnlock()
	c.workerMu.Unlock()
	if _, ok := conn.(*tls.Conn); !ok || parent == nil || url == "" || runID == "" {
		return "", errors.New("公网 MCP 不可用，请检查控制连接和服务端配置")
	}
	secret, err := util.SecureRandomToken(32)
	if err != nil {
		return "", err
	}
	token := runID + "." + secret
	grant := diagnostics.GrantHash(token)
	lifetime, ready, err := c.diagnostics.StartPublic(parent, url, grant)
	if err != nil {
		return "", err
	}
	if err := c.sendOn(conn, &msg.Message{Type: msg.TypeMCPGrant, MCPURL: url, MCP: &msg.MCP{Grant: grant}}); err == nil {
		select {
		case <-ready:
			if lifetime.Err() == nil && ctx.Err() == nil {
				return token, nil
			}
		case <-ctx.Done():
		case <-lifetime.Done():
		case <-time.After(8 * time.Second):
		}
	}
	c.stopDiagnostics()
	return "", errors.New("公网服务端未确认授权，请检查连接和设备审批状态")
}

func (c *Client) stopDiagnostics() {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if grant := c.diagnostics.Stop(); grant != "" && conn != nil {
		if _, secure := conn.(*tls.Conn); secure {
			if err := c.sendOn(conn, &msg.Message{Type: msg.TypeMCPRevoke, MCP: &msg.MCP{Grant: grant}}); err != nil {
				_ = conn.Close()
			}
		}
	}
}

func (c *Client) handleMCP(conn net.Conn, m *msg.Message) {
	if _, ok := conn.(*tls.Conn); !ok {
		return
	}
	if m.Type == msg.TypeMCPConfig {
		if m.MCPURL != "" && !strings.HasPrefix(m.MCPURL, "https://") {
			return
		}
		c.mu.Lock()
		// 服务端只在地址变更时通知。快速关闭再开启可能合并为同一地址的通知，
		// 之前的授权仍已被撤销。
		if c.conn == conn {
			c.diagnostics.StopPublic()
			c.mcpURL = m.MCPURL
		}
		c.mu.Unlock()
		return
	}
	if m.MCP == nil || len(m.MCP.Grant) != 64 {
		return
	}
	if m.Type == msg.TypeMCPReady {
		c.diagnostics.Confirm(m.MCP.Grant)
		return
	}
	if _, ok := diagnostics.Tasks[m.MCP.Task]; !ok || len(m.MCP.RequestID) != 32 || !c.diagnosticBusy.CompareAndSwap(false, true) {
		return
	}
	_, ok := c.startWorker()
	if !ok {
		c.diagnosticBusy.Store(false)
		return
	}
	go func() {
		defer c.workerWg.Done()
		result, ok := c.diagnostics.QueryPublic(m.MCP.Grant, m.MCP.Task)
		reply := &msg.Message{Type: msg.TypeMCPResult, MCP: &msg.MCP{Grant: m.MCP.Grant, RequestID: m.MCP.RequestID, Output: result.Output, Truncated: result.Truncated}}
		if !ok {
			reply.Error = "诊断失败或授权已撤销"
		}
		c.diagnosticBusy.Store(false)
		_ = c.sendOn(conn, reply)
	}()
}

// 配对入口只接受本机面板；不把配对资料放进通用配置或状态接口。
func (d *Dashboard) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !ok || !addr.IP.IsLoopback() || !net.ParseIP(remote).IsLoopback() || r.Host != addr.String() {
		writeJSON(w, 403, map[string]string{"error": "请使用客户端提供的 127.0.0.1 面板地址"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, d.client.diagnosticStatus())
	case http.MethodPost:
		if r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Content-Type") != "application/json" {
			writeJSON(w, 403, map[string]string{"error": "请从本机面板操作"})
			return
		}
		var body struct {
			Action   string `json:"action"`
			Port     int    `json:"port"`
			Password string `json:"password"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
			writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
			return
		}
		d.client.diagnosticOpMu.Lock()
		defer d.client.diagnosticOpMu.Unlock()
		switch body.Action {
		case "stop":
			d.client.stopDiagnostics()
			writeJSON(w, 200, d.client.diagnosticStatus())
		case "start", "startPublic":
			if body.Password == "" || !d.checkAuth(d.client.Config().DashboardUser, body.Password) {
				writeJSON(w, 403, map[string]string{"error": "请确认本机面板密码"})
				return
			}
			if body.Action == "startPublic" {
				token, err := d.client.startPublic(r.Context())
				if err != nil {
					writeJSON(w, 409, map[string]string{"error": err.Error()})
					return
				}
				writeJSON(w, 200, map[string]any{"bearer": token, "status": d.client.diagnosticStatus()})
				return
			}
			if body.Port < 1024 || body.Port > 65535 {
				writeJSON(w, 400, map[string]string{"error": "请选择 1024 到 65535 之间的本地端口"})
				return
			}
			dev, err := d.client.diagnostics.Start(body.Port, d.client.closeCh)
			if err != nil {
				writeJSON(w, 409, map[string]string{"error": "无法开启诊断，请检查端口占用或是否已有会话"})
				return
			}
			writeJSON(w, 200, map[string]any{"device": dev, "status": d.client.diagnosticStatus()})
		default:
			writeJSON(w, 400, map[string]string{"error": "未知操作"})
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
