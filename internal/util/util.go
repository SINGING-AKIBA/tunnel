// Package util 提供内网穿透工具各模块共用的基础能力：
// 随机令牌生成、端口占用检测、字节数格式化、双向拷贝等。
package util

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// SecureRandomToken 使用 crypto/rand 生成 n 字节的十六进制随机字符串。
// 用于接入令牌、面板密码等安全凭据；随机源不可用时必须向调用方返回错误。
func SecureRandomToken(n int) (string, error) {
	return secureRandomToken(rand.Reader, n)
}

func secureRandomToken(source io.Reader, n int) (string, error) {
	if n <= 0 {
		n = 16
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(source, b); err != nil {
		return "", fmt.Errorf("读取安全随机数失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// RandomToken 生成非凭据用途的随机标识。安全凭据必须使用 SecureRandomToken。
func RandomToken(n int) string {
	if n <= 0 {
		n = 16
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		var fb atomic.Int64
		seed := time.Now().UnixNano() ^ fb.Add(1)
		for i := range b {
			b[i] = byte(seed >> (8 * (i % 8)))
			seed = seed*6364136223846793005 + 1442695040888963407
		}
	}
	return hex.EncodeToString(b)
}

// IsPortAvailable 检测某个 TCP 端口当前是否可监听。
func IsPortAvailable(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// NormalizePort 把用户输入规整为合法端口号，非法时返回 0。
func NormalizePort(p int) int {
	if p < 1 || p > 65535 {
		return 0
	}
	return p
}

// FormatBytes 把字节数格式化为易读字符串。
func FormatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 5; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// FormatDuration 把时长格式化为 "1h2m3s" 之类的紧凑中文可读形式。
func FormatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

// SplitHostPort 宽松地拆分 host:port，返回 host 与端口号（失败为 0）。
func SplitHostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		// 可能只有 host 没有 port
		return strings.TrimSpace(addr), 0
	}
	p, _ := strconv.Atoi(portStr)
	return strings.TrimSpace(host), p
}

// CopyBidirectional 在两个连接之间双向拷贝数据，任一方向出错即结束，
// 返回两个方向的累计字节数。
func CopyBidirectional(dst, src io.ReadWriteCloser) (int64, int64) {
	var n1, n2 int64
	done := make(chan struct{}, 2)

	go func() {
		n1, _ = io.Copy(dst, src)
		closeWrite(dst)
		done <- struct{}{}
	}()
	go func() {
		n2, _ = io.Copy(src, dst)
		closeWrite(src)
		done <- struct{}{}
	}()

	<-done
	// 关闭两端促使另一个 io.Copy 尽快返回
	_ = dst.Close()
	_ = src.Close()
	<-done
	return n1, n2
}

// closeWrite 尽力对连接做半关闭，通知对端本方向已无数据。
func closeWrite(c io.Closer) {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// CountingWriter 把写入的字节数累加到 Counter，用于流量统计。
// 它不真正落盘，通常与 io.MultiWriter 配合，挂在真实连接之后。
type CountingWriter struct {
	Counter *atomic.Uint64
}

// Write 实现 io.Writer，仅累加长度后返回，不产生副作用。
func (w CountingWriter) Write(p []byte) (int, error) {
	if w.Counter != nil {
		w.Counter.Add(uint64(len(p)))
	}
	return len(p), nil
}
