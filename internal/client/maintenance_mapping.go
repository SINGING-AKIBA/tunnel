package client

import (
	"context"
	"errors"
	"net"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/util"
)

type mappingChange struct {
	conn               net.Conn
	id, name, response string
	reply              chan *msg.Message
}

func (c *Client) receiveMappingChange(conn net.Conn, m *msg.Message) {
	c.proxyMu.RLock()
	defer c.proxyMu.RUnlock()
	p := c.proxyChange
	if p == nil || p.conn != conn || m.Type != p.response || m.ProxyChangeID != p.id || m.ProxyName != p.name {
		return
	}
	select {
	case p.reply <- m:
	default:
	}
}

// 只提交本机保存且确认过的单条映射。先等待原控制连接的回执，成功后再持久化。
func (c *Client) switchLocalMapping(ctx context.Context, conn net.Conn, option mappingOption, panel int) (string, error) {
	cfg := c.Config()
	if _, ok := findMapping(mappingOptions(cfg, panel), option.Key, option.Kind); !ok || conn == nil || ctx.Err() != nil {
		return "映射或连接已变化，请重新授权", errors.New("已失效")
	}
	var next msg.ProxyConf
	for _, p := range cfg.Proxies {
		if p.Name == option.Name {
			next = *p
			break
		}
	}
	id, err := util.SecureRandomToken(16)
	if err != nil || next.Name == "" {
		return "无法开始切换", errors.New("无法确认映射")
	}
	next.Enabled = option.Kind == "enable_mapping"
	request := &msg.Message{Type: msg.TypeCloseProxy, ProxyName: next.Name, ProxyChangeID: id}
	change := &mappingChange{conn: conn, id: id, name: next.Name, response: msg.TypeCloseProxy, reply: make(chan *msg.Message, 1)}
	if next.Enabled {
		request.Type = msg.TypeNewProxy
		request.Proxies = []*msg.ProxyConf{&next}
		change.response = msg.TypeNewProxyResp
	}
	c.proxyMu.Lock()
	if c.proxyChange != nil {
		c.proxyMu.Unlock()
		return "另有映射正在切换", errors.New("繁忙")
	}
	c.proxyChange = change
	c.proxyMu.Unlock()
	defer func() { c.proxyMu.Lock(); c.proxyChange = nil; c.proxyMu.Unlock() }()
	if ctx.Err() != nil {
		return "授权已结束", ctx.Err()
	}
	if err := c.sendOn(conn, request); err != nil {
		_ = conn.Close()
		return "控制连接不可用", err
	}
	var reply *msg.Message
	select {
	case reply = <-change.reply:
		if reply.Error != "" {
			return "服务端未批准映射，请核对端口策略、占用或域名", errors.New("映射失败")
		}
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
	}
	if reply == nil || ctx.Err() != nil {
		// 回执不确定时让服务端释放这条连接的资源，重连后按原配置恢复。
		_ = conn.Close()
		return "未收到有效确认，保留原配置", errors.New("映射未确认")
	}
	err = c.store.UpdateIf(func(current *config.ClientConfig) error {
		if _, ok := findMapping(mappingOptions(*current, panel), option.Key, option.Kind); !ok || ctx.Err() != nil {
			return errors.New("映射配置已变化")
		}
		for _, p := range current.Proxies {
			if p.Name == next.Name {
				p.Enabled = next.Enabled
				return nil
			}
		}
		return errors.New("映射已删除")
	})
	if err != nil {
		_ = conn.Close()
		return "配置已变化或保存失败，按本机配置恢复", err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.conn != conn {
		return "已保存，请在重连后核对状态", errors.New("连接已更换")
	}
	if next.LocalIP == "" {
		next.LocalIP = "127.0.0.1"
	}
	c.setProxyStatus(&next, next.Enabled, "")
	if !next.Enabled {
		return "映射已停用", nil
	}
	c.proxyMu.Lock()
	defer c.proxyMu.Unlock()
	if st := c.proxies[next.Name]; st != nil {
		st.applyAddress(cfg.ServerAddr, reply.RemoteAddr)
		if st.RemoteAddr != "" && len(st.RemoteAddr) <= 300 {
			return "已建立映射 " + st.RemoteAddr, nil
		}
	}
	return "映射已启用", nil
}
