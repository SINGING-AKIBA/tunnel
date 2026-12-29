package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"tunnel/internal/diagnostics"
	"tunnel/internal/msg"
	"tunnel/internal/util"
)

var errMCPGrantInUse = errors.New("等待旧连接释放")

type diagnosticStatus struct {
	diagnostics.Status
	Remembered         bool                `json:"remembered,omitempty"`
	ConsentWarning     string              `json:"consentWarning,omitempty"`
	DefaultName        string              `json:"defaultName,omitempty"`
	MCPURL             string              `json:"mcpURL,omitempty"`
	Unavailable        string              `json:"unavailable,omitempty"`
	MaintenanceOptions *maintenanceOptions `json:"maintenanceOptions,omitempty"`
}

func (c *Client) diagnosticStatus() diagnosticStatus {
	st := diagnosticStatus{Status: c.diagnostics.Status()}
	if host := hostname(); diagnostics.ValidDisplayName(host) {
		st.DefaultName = host
	}
	saved := c.savedConsent()
	st.Remembered = saved.Grant != ""
	if st.Remembered && st.Address == "" {
		st.DisplayName = saved.DisplayName
		st.Duration = diagnostics.Permanent
		st.ConsentWarning = "已保存永久只读授权，当前未生效。请检查公网入口、设备身份与 TLS 指纹，或撤销后重新授权。"
	}
	if c.diagnosticConsent == nil || c.diagnosticBlocked.Load() {
		st.ConsentWarning = "永久授权记录不可用，请检查本机配置目录读写权限。"
	}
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

// 新授权在面板确认后才交付凭据。恢复只读授权时只重发已绑定的摘要。
func (c *Client) startPublic(ctx context.Context, policy diagnostics.Policy, saved diagnosticConsent, tasks ...diagnostics.LocalTask) (string, error) {
	c.workerMu.Lock()
	parent := c.sessionCtx
	c.mu.RLock()
	conn, url, runID := c.conn, c.mcpURL, c.runID
	identity := c.mcpIdentity
	c.mu.RUnlock()
	c.workerMu.Unlock()
	if _, ok := conn.(*tls.Conn); !ok || parent == nil || url == "" || runID == "" {
		return "", errors.New("公网 MCP 不可用，请检查控制连接和服务端配置")
	}
	binding := consentBinding(identity, url)
	if policy.Duration == diagnostics.Permanent && (binding == "" || c.diagnosticConsent == nil || identity != diagnosticIdentity(c.Config())) {
		return "", errors.New("永久授权需要可写的配置目录、固定的 TLS 指纹和当前设备身份")
	}
	var token string
	grant := saved.Grant
	if grant == "" {
		secret, err := util.SecureRandomToken(32)
		if err != nil {
			return "", err
		}
		token = runID + "." + secret
		grant = diagnostics.GrantHash(token)
	} else if policy.Duration != diagnostics.Permanent || saved.Binding != binding || ctx != parent {
		return "", errors.New("已保存授权与当前设备或入口不符")
	}
	lifetime, ready, err := c.diagnostics.StartPublic(parent, url, grant, policy, tasks...)
	if err != nil {
		return "", err
	}
	if err := c.sendOn(conn, &msg.Message{Type: msg.TypeMCPGrant, MCPURL: url, MCP: &msg.MCP{Grant: grant, MCPPolicy: msg.MCPPolicy(policy), ToolVersion: msg.MCPToolVersion}}); err == nil {
		select {
		case err := <-ready:
			if err != nil {
				c.stopDiagnostics()
				return "", err
			}
			if lifetime.Err() == nil && ctx.Err() == nil {
				if policy.Duration == diagnostics.Permanent && token != "" {
					if err := c.diagnosticConsent.Set(diagnosticConsent{Grant: grant, Binding: binding, DisplayName: policy.DisplayName}); err != nil {
						c.stopDiagnostics()
						return "", errors.New("无法保存永久授权，请检查本机配置目录写入权限")
					}
				}
				return token, nil
			}
		case <-ctx.Done():
		case <-lifetime.Done():
		case <-time.After(8 * time.Second):
		}
	}
	c.stopDiagnostics()
	return "", errors.New("公网服务端未确认授权，请检查两端版本、连接和设备审批状态")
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
		current := c.conn == conn
		if current {
			c.diagnostics.StopPublic()
			c.mcpURL = m.MCPURL
		}
		c.mu.Unlock()
		if current && m.MCPURL != "" {
			c.resumeDiagnostics()
		}
		return
	}
	c.mu.RLock()
	current := c.conn == conn
	c.mu.RUnlock()
	if !current {
		return
	}
	if m.MCP == nil || len(m.MCP.Grant) != 64 {
		return
	}
	if m.Type == msg.TypeMCPReady {
		var result error
		if current := c.diagnostics.Status().Policy; current.AllowMaintenance && !m.MCP.AllowMaintenance {
			c.diagnostics.Acknowledge(m.MCP.Grant, current, errors.New("服务端不支持运维授权，请升级服务端"))
			return
		}
		if m.ErrorCode == msg.ErrorCodeMCPGrantInUse {
			result = errMCPGrantInUse
		} else if m.ErrorCode != "" || m.Error != "" {
			result = errors.New("服务端未批准本次授权")
		}
		c.diagnostics.Acknowledge(m.MCP.Grant, diagnostics.Policy(m.MCP.MCPPolicy), result)
		return
	}
	if m.Type != msg.TypeMCPQuery || !c.diagnostics.Status().Policy.Allows(m.MCP.Task, true) || len(m.MCP.RequestID) != 32 || !c.diagnosticBusy.CompareAndSwap(false, true) {
		return
	}
	_, ok := c.startWorker()
	if !ok {
		c.diagnosticBusy.Store(false)
		return
	}
	go func() {
		defer c.workerWg.Done()
		var ok bool
		reply := &msg.Message{Type: msg.TypeMCPResult, MCP: &msg.MCP{Grant: m.MCP.Grant, RequestID: m.MCP.RequestID}}
		if diagnostics.IsMaintenance(m.MCP.Task) && len(m.MCP.Maintenance) == 0 {
			reply.MCP.Maintenance, ok = c.diagnostics.Maintenance(m.MCP.Grant, m.MCP.Task, m.MCP.TaskIDs)
		} else if len(m.MCP.TaskIDs) == 0 {
			var result diagnostics.Result
			result, ok = c.diagnostics.QueryPublic(m.MCP.Grant, m.MCP.Task)
			reply.MCP.Output, reply.MCP.Truncated = result.Output, result.Truncated
		}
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
		st := d.client.diagnosticStatus()
		if st.Address == "" && !st.Remembered && st.MCPURL != "" {
			options := d.client.maintenanceOptions(addr.Port)
			st.MaintenanceOptions = &options
		}
		writeJSON(w, 200, st)
	case http.MethodPost:
		if r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Content-Type") != "application/json" {
			writeJSON(w, 403, map[string]string{"error": "请从本机面板操作"})
			return
		}
		var body struct {
			diagnostics.Policy
			ConfirmPermanent   bool                `json:"confirmPermanent"`
			ConfirmMaintenance bool                `json:"confirmMaintenance"`
			Tasks              []maintenanceChoice `json:"tasks"`
			RequestID          string              `json:"requestId"`
			Action             string              `json:"action"`
			Port               int                 `json:"port"`
			Password           string              `json:"password"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
			return
		}
		d.client.diagnosticOpMu.Lock()
		defer d.client.diagnosticOpMu.Unlock()
		switch body.Action {
		case "stop":
			d.client.stopDiagnostics()
			if err := d.client.forgetConsent(); err != nil {
				writeJSON(w, 409, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, 200, d.client.diagnosticStatus())
		case "approveDNS", "denyDNS":
			approve := body.Action == "approveDNS"
			if approve && (body.Password == "" || !d.checkAuth(d.client.Config().DashboardUser, body.Password)) {
				writeJSON(w, 403, map[string]string{"error": "请确认本机面板密码"})
				return
			}
			if !d.client.diagnostics.DecideDNS(body.RequestID, approve) {
				writeJSON(w, 409, map[string]string{"error": "申请已失效或已处理"})
				return
			}
			if approve {
				ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
				defer cancel()
				err := d.flushDNS(ctx)
				d.client.diagnostics.FinishDNS(body.RequestID, err == nil)
				if err != nil {
					writeJSON(w, 409, map[string]string{"error": "系统未能刷新 DNS 缓存，请检查本机权限和系统支持。Linux 需要 systemd-resolved。"})
					return
				}
			}
			writeJSON(w, 200, d.client.diagnosticStatus())
		case "start", "startPublic":
			if body.Password == "" || !d.checkAuth(d.client.Config().DashboardUser, body.Password) {
				writeJSON(w, 403, map[string]string{"error": "请确认本机面板密码"})
				return
			}
			if d.client.savedConsent().Grant != "" {
				writeJSON(w, 409, map[string]string{"error": "请先撤销本机已保存的永久只读授权"})
				return
			}
			if body.Action == "startPublic" {
				body.DisplayName = strings.TrimSpace(body.DisplayName)
				if body.DisplayName == "" && diagnostics.ValidDisplayName(hostname()) {
					body.DisplayName = hostname()
				}
				if _, err := body.Policy.Lifetime(); err != nil {
					writeJSON(w, 400, map[string]string{"error": err.Error()})
					return
				}
				if body.Duration == diagnostics.Permanent && !body.ConfirmPermanent {
					writeJSON(w, 400, map[string]string{"error": "请确认重连或重启后自动恢复只读授权"})
					return
				}
				tasks, err := d.client.buildMaintenance(body.Policy, body.Tasks, body.ConfirmMaintenance, addr.Port)
				if err != nil {
					writeJSON(w, 400, map[string]string{"error": err.Error()})
					return
				}
				token, err := d.client.startPublic(r.Context(), body.Policy, diagnosticConsent{}, tasks...)
				if err != nil {
					writeJSON(w, 409, map[string]string{"error": err.Error()})
					return
				}
				writeJSON(w, 200, map[string]any{"bearer": token, "status": d.client.diagnosticStatus()})
				return
			}
			if body.AllowMaintenance || body.ConfirmMaintenance || len(body.Tasks) != 0 {
				writeJSON(w, 400, map[string]string{"error": "本机配对仅支持只读诊断"})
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
