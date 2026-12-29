package client

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/diagnostics"
)

// 仅保存永久只读授权的摘要。不能用此文件作为 Bearer，恢复时不会从磁盘读取操作权限。
type diagnosticConsent struct {
	Grant       string `json:"grant,omitempty"`
	Binding     string `json:"binding,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
}

func diagnosticIdentity(cfg config.ClientConfig) string {
	if cfg.WireGuardServerFingerprint == "" {
		return ""
	}
	fields, _ := json.Marshal([]any{hostname(), cfg.ServerAddr, cfg.ServerPort, strings.ToLower(cfg.WireGuardServerFingerprint),
		cfg.WireGuardUserID, cfg.WireGuardDeviceID, cfg.WireGuardOnly, cfg.Token, cfg.WireGuardDeviceToken})
	return diagnostics.GrantHash(string(fields))
}

func consentBinding(identity, url string) string {
	if identity == "" || url == "" {
		return ""
	}
	return diagnostics.GrantHash(identity + "\n" + url)
}

func (c *Client) savedConsent() diagnosticConsent {
	if c.diagnosticConsent == nil {
		return diagnosticConsent{}
	}
	return c.diagnosticConsent.Get()
}

func (c *Client) forgetConsent() error {
	if c.diagnosticConsent == nil {
		return errors.New("无法读取本机授权记录，请检查配置目录权限")
	}
	if c.savedConsent().Grant == "" {
		return nil
	}
	c.diagnosticBlocked.Store(true)
	if err := c.diagnosticConsent.Set(diagnosticConsent{}); err != nil {
		return errors.New("当前访问已停止，永久记录清除失败。请检查配置目录写权限并重试，重启后记录可能恢复")
	}
	c.diagnosticBlocked.Store(false)
	return nil
}

// 必须让 readLoop 继续接收授权确认。与本机授权、撤销串行，避免已排队的恢复覆盖撤销。
func (c *Client) resumeDiagnostics() {
	saved := c.savedConsent()
	if len(saved.Grant) != 64 || saved.Binding == "" {
		return
	}
	if _, err := hex.DecodeString(saved.Grant); err != nil {
		return
	}
	ctx, ok := c.startWorker()
	if !ok {
		return
	}
	go func() {
		defer c.workerWg.Done()
		// 心跳最多约两分钟清理失联的旧连接。只在服务端明确报告冲突时退避重试。
		for _, delay := range []int{0, 1, 3, 10, 20, 35, 60} {
			if delay > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(delay) * time.Second):
				}
			}
			if !errors.Is(c.restoreConsent(ctx, saved), errMCPGrantInUse) {
				return
			}
		}
	}()
}

func (c *Client) restoreConsent(ctx context.Context, saved diagnosticConsent) error {
	c.diagnosticOpMu.Lock()
	defer c.diagnosticOpMu.Unlock()
	if ctx.Err() != nil || c.diagnosticBlocked.Load() || c.savedConsent() != saved {
		return nil
	}
	// 另一进程可能已经撤销授权。磁盘记录变化或无法读取时，禁止从旧内存快照恢复。
	data, err := os.ReadFile(c.diagnosticConsent.Path())
	var current diagnosticConsent
	if err != nil || json.Unmarshal(data, &current) != nil || current != saved {
		return nil
	}
	policy := diagnostics.Policy{Duration: diagnostics.Permanent, DisplayName: saved.DisplayName}
	_, err = c.startPublic(ctx, policy, saved)
	return err
}

func (c *Client) diagnosticVPN() diagnostics.VPNStatus {
	st := c.WireGuardStatus()
	return diagnostics.VPNStatus{State: string(st.State), Mode: st.Mode, HasHandshake: st.HasHandshake,
		ReceiveBytes: st.ReceiveBytes, TransmitBytes: st.TransmitBytes, CleanupPending: st.CleanupPending}
}
