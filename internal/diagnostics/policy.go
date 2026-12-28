package diagnostics

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tunnel/internal/msg"
)

type Policy msg.MCPPolicy

const Permanent = "permanent"

// Context 由客户端和服务端分别调用。永久只读授权也随当前控制连接结束。
func (p Policy) Context(parent context.Context) (context.Context, context.CancelFunc, error) {
	d, err := p.Lifetime()
	if err != nil {
		return nil, nil, err
	}
	if d == 0 {
		ctx, cancel := context.WithCancel(parent)
		return ctx, cancel, nil
	}
	ctx, cancel := context.WithTimeout(parent, d)
	return ctx, cancel, nil
}

func (p Policy) Lifetime() (time.Duration, error) {
	if !ValidDisplayName(p.DisplayName) {
		return 0, errors.New("设备名称限 48 个字符，可用文字、数字、空格、点、下划线和短横线")
	}
	var d time.Duration
	switch p.Duration {
	case "", "1h":
		d = Lifetime
	case "15m":
		d = 15 * time.Minute
	case "8h":
		d = 8 * time.Hour
	case "24h":
		d = 24 * time.Hour
	case "7d":
		d = 7 * 24 * time.Hour
	case Permanent:
		if p.AllowDNSRequest || p.AllowMaintenance {
			return 0, errors.New("永久授权仅限只读诊断")
		}
	default:
		return 0, errors.New("请选择有效的授权时长")
	}
	return d, nil
}

// 空名兼容旧客户端，显示时采用经过同样检查的主机名。
func ValidDisplayName(name string) bool {
	if strings.TrimSpace(name) != name || utf8.RuneCountInString(name) > 48 {
		return false
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !strings.ContainsRune(" ._-", r) {
			return false
		}
	}
	return true
}

func (s *Session) validLocked(a *access) bool {
	return a != nil && s.active == a && a.ctx.Err() == nil &&
		(a.grant == "" || s.status.Confirmed) &&
		(s.status.Duration == Permanent || time.Now().Before(s.status.Expires))
}
