// Package log 提供轻量级分级日志，同时把最近日志写入环形缓冲，
// 供服务端/客户端 Web 面板实时展示。
package log

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Level 日志级别。
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

// ParseLevel 把字符串解析为日志级别，无法识别时回落到 Info。
func ParseLevel(s string) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug", "trace":
		return LevelDebug
	case "warn", "warning":
		return LevelWarn
	case "error", "err":
		return LevelError
	default:
		return LevelInfo
	}
}

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	default:
		return "INFO"
	}
}

// Entry 单条日志记录，用于面板展示。
type Entry struct {
	Time  int64  `json:"time"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

const ringCap = 800

var (
	mu   sync.RWMutex
	cur            = LevelInfo
	ring           = make([]Entry, 0, ringCap)
	out  io.Writer = os.Stdout
	tag            = ""
)

// SetTag 设置日志前缀，用于区分模块（如 [server] / [client]）。
func SetTag(t string) {
	mu.Lock()
	tag = t
	mu.Unlock()
}

// SetLevel 设置全局日志级别。
func SetLevel(l Level) {
	mu.Lock()
	cur = l
	mu.Unlock()
}

// SetOutput 重定向日志输出，主要用于测试。
func SetOutput(w io.Writer) {
	mu.Lock()
	out = w
	mu.Unlock()
}

// Entries 返回最近 n 条日志（按时间正序）。n<=0 表示全部。
func Entries(n int) []Entry {
	mu.RLock()
	defer mu.RUnlock()
	total := len(ring)
	start := 0
	if n > 0 && total > n {
		start = total - n
	}
	res := make([]Entry, total-start)
	copy(res, ring[start:])
	return res
}

// Clear 清空日志缓冲。
func Clear() {
	mu.Lock()
	ring = ring[:0]
	mu.Unlock()
}

func write(l Level, format string, args ...any) {
	mu.RLock()
	enabled := l >= cur
	t := tag
	w := out
	mu.RUnlock()

	if !enabled {
		return
	}

	msg := fmt.Sprintf(format, args...)
	now := time.Now()

	if t != "" {
		fmt.Fprintf(w, "%s [%-5s] [%s] %s\n", now.Format("2006-01-02 15:04:05"), l, t, msg)
	} else {
		fmt.Fprintf(w, "%s [%-5s] %s\n", now.Format("2006-01-02 15:04:05"), l, msg)
	}

	mu.Lock()
	full := msg
	if t != "" {
		full = t + " · " + msg
	}
	ring = append(ring, Entry{Time: now.UnixMilli(), Level: l.String(), Msg: full})
	if len(ring) > ringCap {
		ring = append(ring[:0], ring[len(ring)-ringCap:]...)
	}
	mu.Unlock()
}

// Debugf 输出调试日志。
func Debugf(format string, args ...any) { write(LevelDebug, format, args...) }

// Infof 输出信息日志。
func Infof(format string, args ...any) { write(LevelInfo, format, args...) }

// Warnf 输出警告日志。
func Warnf(format string, args ...any) { write(LevelWarn, format, args...) }

// Errorf 输出错误日志。
func Errorf(format string, args ...any) { write(LevelError, format, args...) }
