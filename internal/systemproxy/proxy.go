// Package systemproxy 仅在本地用户明确授权时接管桌面代理设置。
package systemproxy

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
)

var (
	ErrConflict    = errors.New("检测到系统已启用代理或自动检测，请先确认是否允许临时接管")
	ErrUnsupported = errors.New("当前桌面环境不支持自动配置系统代理，请手动设置应用代理")
	errBusy        = errors.New("系统代理恢复文件已被占用，请检查是否有其他 Tunnel 客户端正在运行")
	errSnapshot    = errors.New("无法安全读写系统代理恢复文件，请检查本地用户和文件权限")
	errSettings    = errors.New("无法读取或修改系统代理，请检查桌面会话及代理设置权限")
	errChanged     = errors.New("系统代理设置已变化，请刷新后重试")
)

// Status 不包含原代理地址、用户信息或 PAC URL。
type Status struct {
	Supported bool   `json:"supported"`
	Active    bool   `json:"active"`
	Platform  string `json:"platform"`
}

type settings map[string]string

type driver interface {
	read(scope string) (settings, error)
	active(settings) bool
	plan(before settings, mode, target string) (settings, error)
	write(from, to settings) error
}

func Inspect() (Status, error) {
	status := Status{Platform: runtime.GOOS}
	d := desktop()
	if d == nil {
		return status, nil
	}
	s, err := d.read("")
	if err != nil {
		return status, err
	}
	status.Supported = true
	status.Active = d.active(s)
	return status, nil
}

func validTarget(mode, target string) bool {
	if mode == "pac" {
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.Path == "" || strings.ContainsAny(target, "\r\n#'\\") {
			return false
		}
		target = u.Host
	} else if mode != "auto" {
		return false
	}
	ap, err := netip.ParseAddrPort(target)
	return err == nil && ap.Port() != 0 && ap.String() == target && ap.Addr() == netip.MustParseAddr("127.0.0.1")
}

// 持有快照文件的独占锁直至断开。另一客户端启动时不能误恢复正在使用的设置。
type backup struct {
	Version  int
	Platform string
	Mode     string
	Target   string
	Before   settings
}

type lease struct {
	mu            sync.Mutex
	file          *os.File
	d             driver
	before, after settings
}

const maxBackup = 128 << 10

// Apply 只接受本机监听地址。replace 仅表示本次允许临时接管已有代理。
// 调用者应在关闭本机代理之前调用返回的恢复函数，包括返回错误但恢复函数非空的情况。
func Apply(statePath, mode, target string, replace bool) (func() error, error) {
	return apply(desktop(), statePath, mode, target, replace)
}

func apply(d driver, path, mode, target string, replace bool) (func() error, error) {
	if d == nil {
		return nil, ErrUnsupported
	}
	if !validTarget(mode, target) {
		return nil, errors.New("系统代理必须指向 Tunnel 的本机回环端口")
	}
	before, err := d.read("")
	if err != nil {
		return nil, err
	}
	if d.active(before) && !replace {
		return nil, ErrConflict
	}
	after, err := d.plan(before, mode, target)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(backup{1, runtime.GOOS, mode, target, before})
	if err != nil {
		return nil, errSnapshot
	}
	data, err = protect(data)
	if err != nil || len(data) > maxBackup {
		return nil, errSnapshot
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errBusy
		}
		return nil, errSnapshot
	}
	l := &lease{file: f, d: d, before: before, after: after}
	if err = lock(f); err != nil {
		return nil, errors.Join(errBusy, l.finish())
	}
	if _, err = f.Write(data); err != nil || f.Sync() != nil {
		_ = l.finish()
		return nil, errSnapshot
	}
	// 写盘期间其他程序可能更改代理，授权不应扩展到新设置。
	current, err := d.read(before["scope"])
	if err != nil || !maps.Equal(current, before) {
		return nil, errors.Join(errChanged, l.finish())
	}
	err = d.write(before, after)
	if err == nil {
		current, err = d.read(before["scope"])
		if err == nil && !maps.Equal(current, after) {
			err = errChanged
		}
	}
	if err != nil {
		if undo := l.restore(); undo != nil {
			return l.restore, errors.Join(err, undo)
		}
		return nil, err
	}
	return l.restore, nil
}

func (l *lease) finish() error {
	f := l.file
	l.file = nil
	info, err := f.Stat()
	if f.Close() != nil || err != nil {
		return errSnapshot
	}
	current, err := os.Lstat(f.Name())
	if err != nil || !os.SameFile(info, current) || os.Remove(f.Name()) != nil {
		return errSnapshot
	}
	return nil
}

func (l *lease) restore() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	current, err := l.d.read(l.before["scope"])
	if err != nil {
		return err
	}
	// 仅当仍是本次写入的配置时恢复。用户或其他代理的新设置优先。
	if maps.Equal(current, l.after) && !maps.Equal(current, l.before) {
		if err = l.d.write(current, l.before); err != nil {
			return err
		}
		current, err = l.d.read(l.before["scope"])
		if err != nil {
			return err
		}
		if !maps.Equal(current, l.before) {
			return errSettings
		}
	}
	return l.finish()
}

// Recover 在启动时处理上次意外退出遗留的快照。快照不存在时不会访问系统代理。
func Recover(statePath string) error {
	return recoverFile(desktop(), statePath)
}

func recoverFile(d driver, path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBackup {
		return errSnapshot
	}
	if d == nil {
		return ErrUnsupported
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return errSnapshot
	}
	l := &lease{d: d, file: f}
	defer func() {
		if l.file != nil {
			_ = f.Close()
		}
	}()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(info, fi) {
		return errSnapshot
	}
	if lock(f) != nil {
		return errBusy
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBackup+1))
	if err != nil || len(raw) == 0 || len(raw) > maxBackup {
		return errSnapshot
	}
	raw, err = unprotect(raw)
	var b backup
	if err != nil || json.Unmarshal(raw, &b) != nil || b.Version != 1 || b.Platform != runtime.GOOS || len(b.Before) == 0 || !validTarget(b.Mode, b.Target) {
		return errSnapshot
	}
	l.before = b.Before
	l.after, err = d.plan(b.Before, b.Mode, b.Target)
	if err != nil {
		return errSnapshot
	}
	return l.restore()
}
