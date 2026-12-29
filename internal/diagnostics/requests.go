package diagnostics

import (
	"fmt"
	"net/http"
	"time"

	"tunnel/internal/util"
)

const (
	GetVPN     = "get_vpn_status"
	RequestDNS = "request_dns_flush"
	DNSResult  = "get_dns_flush_status"
)

// 公网工具不接收命令、参数或路径。本机配对文件不能启动交互申请。
var PublicTasks = map[string]string{
	GetVPN:     "读取 Tunnel VPN 模式、连接、握手和流量统计，不包含地址及密钥",
	RequestDNS: "请求本机用户在 60 秒内确认刷新 DNS 缓存。仅创建待确认申请，不会直接刷新",
	DNSResult:  "查询最近一次 DNS 缓存刷新申请的处理结果",
}

func (p Policy) Allows(name string, public bool) bool {
	if _, ok := Tasks[name]; ok {
		return true
	}
	if !public {
		return false
	}
	if IsMaintenance(name) {
		return p.AllowMaintenance && p.Duration != Permanent
	}
	return name == GetVPN || (p.AllowDNSRequest && p.Duration != Permanent && (name == RequestDNS || name == DNSResult))
}

type VPNStatus struct {
	State          string
	Mode           string
	HasHandshake   bool
	ReceiveBytes   uint64
	TransmitBytes  uint64
	CleanupPending bool
}

func (v VPNStatus) String() string {
	return fmt.Sprintf("状态 %s\n模式 %s\n已握手 %t\n接收字节 %d\n发送字节 %d\n等待清理 %t", v.State, v.Mode, v.HasHandshake, v.ReceiveBytes, v.TransmitBytes, v.CleanupPending)
}

type DNSRequest struct {
	ID      string    `json:"id"`
	Expires time.Time `json:"expires"`
}

func (s *Session) expireDNSLocked() {
	if req := s.status.PendingDNS; req != nil && (!time.Now().Before(req.Expires) || !s.validLocked(s.active)) {
		s.status.PendingDNS = nil
		if s.active != nil {
			s.active.dnsResult = "申请已过期，未执行"
		}
		s.recordLocked(RequestDNS, "已过期")
	}
}

func (s *Session) dnsQueryLocked(a *access, name string) (Result, int) {
	s.expireDNSLocked()
	if name == DNSResult {
		out := a.dnsResult
		if out == "" {
			out = "本次授权中还没有刷新申请"
		}
		s.recordLocked(name, "完成")
		return Result{Output: out}, http.StatusOK
	}
	if time.Since(a.lastDNS) < time.Minute || s.status.PendingDNS != nil {
		return Result{}, http.StatusTooManyRequests
	}
	id, err := util.SecureRandomToken(16)
	if err != nil {
		return Result{}, http.StatusInternalServerError
	}
	a.lastDNS = time.Now()
	a.dnsID = id
	expires := a.lastDNS.Add(time.Minute)
	if s.status.Expires.Before(expires) {
		expires = s.status.Expires
	}
	a.dnsResult = "已请求本机用户确认，尚未执行。请在 " + expires.Format(time.RFC3339) + " 前打开客户端 AI 诊断页处理"
	s.status.PendingDNS = &DNSRequest{ID: id, Expires: expires}
	s.recordLocked(name, "等待本机确认")
	return Result{Output: a.dnsResult}, http.StatusOK
}

// DecideDNS 只供本机面板使用，一次性消费与当前授权绑定的请求。
func (s *Session) DecideDNS(id string, approve bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireDNSLocked()
	if req := s.status.PendingDNS; req == nil || req.ID != id {
		return false
	}
	s.status.PendingDNS = nil
	result := "本机已拒绝，未执行"
	if approve {
		result = "本机已确认，正在刷新"
	}
	s.active.dnsResult = result
	s.recordLocked(RequestDNS, result)
	return true
}

func (s *Session) FinishDNS(id string, success bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := "刷新失败，请在本机检查权限和系统支持"
	if success {
		result = "本机已向系统提交 DNS 缓存刷新请求"
	}
	if a := s.active; a != nil && a.dnsID == id {
		a.dnsResult = result
	}
	s.recordLocked(RequestDNS, result)
}
