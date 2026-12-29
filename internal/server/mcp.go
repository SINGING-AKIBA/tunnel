package server

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/time/rate"

	"tunnel/internal/diagnostics"
	"tunnel/internal/msg"
	"tunnel/internal/util"
)

// 每份授权只关联一条控制连接。同一设备最多一项查询在途。
type publicGrant struct {
	owner   *Control
	policy  diagnostics.Policy
	modern  bool
	name    string
	hash    string
	url     string
	ctx     context.Context
	cancel  context.CancelFunc
	limiter *rate.Limiter
	queries *rate.Limiter

	// 受 Control.mcpMu 保护。
	requestID string
	reply     chan *msg.Message
}

func (c *Control) canDiagnose() bool {
	if !c.mcpAllowed || c.server.mcp.publicURL() == "" {
		return false
	}
	select {
	case <-c.closed:
		return false
	default:
	}
	if c.mcpDeviceID != "" {
		device, err := c.server.wireguardRegistry.Get(c.mcpDeviceID)
		return err == nil && device.Enabled && device.RevokedAt == nil && device.ApprovalStatus == "approved" && device.PublicKey == c.info.WireGuardPublicKey
	}
	token := c.server.Config().Token
	return token != "" && c.info.Token == token
}

func (c *Control) revokeMCP(hash string) {
	c.mcpMu.Lock()
	defer c.mcpMu.Unlock()
	if g := c.mcpGrant; g != nil && (hash == "" || g.hash == hash) {
		c.mcpGrant = nil
		c.server.mcp.grants.CompareAndDelete(g.hash, g)
		g.cancel()
	}
}

func (c *Control) handleMCP(m *msg.Message) error {
	data := m.MCP
	if !c.mcpAllowed || data == nil || len(data.Grant) != 64 {
		return errors.New("无效的 MCP 授权")
	}
	switch m.Type {
	case msg.TypeMCPGrant:
		if _, err := hex.DecodeString(data.Grant); err != nil || !c.canDiagnose() {
			return errors.New("设备无法启用 MCP")
		}
		c.mcpMu.Lock()
		url := c.server.mcp.publicURL()
		if url == "" || (m.MCPURL != "" && url != m.MCPURL) {
			c.mcpMu.Unlock()
			return errors.New("公网 MCP 地址已变更")
		}
		policy := diagnostics.Policy(data.MCPPolicy)
		if policy.AllowMaintenance && data.ToolVersion < msg.MCPMaintenanceVersion {
			c.mcpMu.Unlock()
			return errors.New("客户端版本不支持运维清单")
		}
		ctx, cancel, err := policy.Context(context.Background())
		if err != nil {
			c.mcpMu.Unlock()
			return err
		}
		name := policy.DisplayName
		if name == "" {
			name = c.info.Hostname
			if name == "" || !diagnostics.ValidDisplayName(name) {
				name = "设备"
			}
		}
		g := &publicGrant{
			owner: c, policy: policy, modern: data.ToolVersion >= msg.MCPDiagnosticsVersion,
			name: name, hash: data.Grant, url: url, ctx: ctx, cancel: cancel,
			limiter: rate.NewLimiter(5, 12), queries: rate.NewLimiter(5, 12),
		}
		if old := c.mcpGrant; old != nil {
			c.server.mcp.grants.CompareAndDelete(old.hash, old)
			old.cancel()
			c.mcpGrant = nil
		}
		if _, exists := c.server.mcp.grants.LoadOrStore(g.hash, g); exists || !c.canDiagnose() {
			c.server.mcp.grants.CompareAndDelete(g.hash, g)
			cancel()
			c.mcpMu.Unlock()
			if exists && g.modern && policy.Duration == diagnostics.Permanent {
				return c.SendMsg(&msg.Message{Type: msg.TypeMCPReady, ErrorCode: msg.ErrorCodeMCPGrantInUse,
					MCP: &msg.MCP{Grant: g.hash, MCPPolicy: data.MCPPolicy}})
			}
			return errors.New("无法登记此设备的 MCP 授权")
		}
		c.mcpGrant = g
		context.AfterFunc(ctx, func() {
			c.server.mcp.grants.CompareAndDelete(g.hash, g)
			c.mcpMu.Lock()
			if c.mcpGrant == g {
				c.mcpGrant = nil
			}
			c.mcpMu.Unlock()
		})
		c.mcpMu.Unlock()
		return c.SendMsg(&msg.Message{Type: msg.TypeMCPReady, MCP: &msg.MCP{Grant: g.hash, MCPPolicy: data.MCPPolicy}})
	case msg.TypeMCPRevoke:
		c.revokeMCP(data.Grant)
	case msg.TypeMCPResult:
		c.mcpMu.Lock()
		defer c.mcpMu.Unlock()
		g := c.mcpGrant
		if g != nil && g.hash == data.Grant && g.reply != nil && g.requestID == data.RequestID {
			select {
			case g.reply <- m:
			default:
			}
		}
	}
	return nil
}

func (g *publicGrant) valid() bool {
	return g.ctx.Err() == nil && g.url == g.owner.server.mcp.publicURL() && g.owner.canDiagnose()
}

func (g *publicGrant) allows(name string) bool {
	if !g.modern {
		return name == "get_system_info" || name == "get_disk_usage" || name == "list_processes"
	}
	return g.policy.Allows(name, true)
}

func (c *Control) queryDevice(ctx context.Context, g *publicGrant, name string) (diagnostics.Result, error) {
	if diagnostics.IsMaintenance(name) {
		return diagnostics.Result{}, errors.New("请选择本机运维任务")
	}
	reply, err := c.callDevice(ctx, g, name, nil)
	if err != nil {
		return diagnostics.Result{}, err
	}
	return diagnostics.Result{Output: reply.Output, Truncated: reply.Truncated}, nil
}

func (c *Control) callDevice(ctx context.Context, g *publicGrant, name string, taskIDs []string) (*msg.MCP, error) {
	if (name == diagnostics.RunMaintenance && !diagnostics.ValidTaskIDs(taskIDs)) || (name != diagnostics.RunMaintenance && len(taskIDs) > 0) {
		return nil, errors.New("任务编号无效")
	}
	if !g.allows(name) || g.owner != c || !g.valid() {
		return nil, errors.New("无权访问此设备")
	}
	if !g.queries.Allow() {
		return nil, errors.New("此设备请求过于频繁，请稍后重试")
	}
	id, err := util.SecureRandomToken(16)
	if err != nil {
		return nil, err
	}
	reply := make(chan *msg.Message, 1)
	c.mcpMu.Lock()
	if c.mcpGrant != g || g.ctx.Err() != nil || g.reply != nil {
		c.mcpMu.Unlock()
		return nil, errors.New("设备正在处理其他请求或授权已失效")
	}
	g.requestID, g.reply = id, reply
	c.mcpMu.Unlock()
	defer func() {
		c.mcpMu.Lock()
		g.requestID, g.reply = "", nil
		c.mcpMu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := c.SendMsg(&msg.Message{Type: msg.TypeMCPQuery, MCP: &msg.MCP{Grant: g.hash, RequestID: id, Task: name, TaskIDs: taskIDs}}); err != nil {
		return nil, errors.New("设备不可达")
	}
	select {
	case <-g.ctx.Done():
		return nil, errors.New("授权已失效")
	case <-ctx.Done():
		return nil, errors.New("设备响应超时或请求已取消")
	case m := <-reply:
		if m.Error != "" || len(m.MCP.Output) > 64<<10 || !g.valid() {
			return nil, errors.New("设备处理失败或授权已失效")
		}
		return m.MCP, nil
	}
}
