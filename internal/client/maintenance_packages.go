package client

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"tunnel/internal/diagnostics"
)

// 程序和参数由本机适配器选定。包名只来自本机面板，不经过远程任务参数。
type packageManager struct {
	ID          string `json:"id"`
	Example     string `json:"example"`
	Pattern     string `json:"pattern"`
	Unavailable string `json:"unavailable,omitempty"`
	CheckOnly   bool   `json:"checkOnly,omitempty"`
	exe         string
}

func localManagers() []packageManager {
	var managers []packageManager
	switch runtime.GOOS {
	case "windows":
		managers = []packageManager{{ID: "winget", Example: "Mozilla.Firefox", exe: wingetPath()}}
	case "linux":
		managers = []packageManager{{ID: "apt", Example: "jq", exe: "/usr/bin/apt-get"}}
	case "darwin":
		brew := "/opt/homebrew/bin/brew"
		if runtime.GOARCH != "arm64" {
			brew = "/usr/local/bin/brew"
		}
		managers = []packageManager{{ID: "brew", Example: "jq", exe: brew}, {ID: "brew-cask", Example: "firefox", exe: brew}}
	}
	for i := range managers {
		m := &managers[i]
		m.Pattern = packagePatterns[m.ID].String()
		if _, err := os.Stat(m.exe); err != nil {
			m.Unavailable = "本机未找到对应包管理器"
		} else if m.ID == "apt" && !hasAdminPrivileges() {
			m.CheckOnly = true
		} else if m.ID != "apt" && hasAdminPrivileges() {
			m.Unavailable = "请用普通用户运行客户端后再授权软件任务"
		}
	}
	return managers
}

var brewName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.+@-]*[a-z0-9])?$`)
var packagePatterns = map[string]*regexp.Regexp{
	"winget":    regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9][A-Za-z0-9_-]*)+$`),
	"apt":       regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*[a-z0-9]$`),
	"brew":      brewName,
	"brew-cask": brewName,
}

func packageArgs(manager, kind, id string) ([]string, error) {
	pattern := packagePatterns[manager]
	if pattern == nil || len(id) > 128 || strings.Contains(id, "..") || !pattern.MatchString(id) ||
		(kind != "install" && kind != "upgrade" && kind != "check") {
		return nil, errors.New("请填写本机包管理器的准确软件标识，不能包含命令、地址或路径")
	}
	if kind == "check" {
		switch manager {
		case "apt":
			return []string{"--show", "--showformat=${db:Status-Status} ${Version}\n", id}, nil
		case "winget":
			return []string{"list", "--id", id, "--exact", "--source", "winget", "--disable-interactivity"}, nil
		case "brew":
			return []string{"list", "--versions", "--formula", "homebrew/core/" + id}, nil
		case "brew-cask":
			return []string{"list", "--versions", "--cask", "homebrew/cask/" + id}, nil
		}
	}
	switch manager {
	case "winget":
		args := []string{kind, "--id", id, "--exact", "--source", "winget", "--disable-interactivity"}
		if kind == "install" {
			args = append(args, "--no-upgrade")
		}
		return args, nil
	case "apt":
		mode := "--no-upgrade"
		if kind == "upgrade" {
			mode = "--only-upgrade"
		}
		// 显式精确模式避免含点号的软件名在找不到时退化成正则匹配。
		return []string{"--assume-yes", "--no-remove", "--no-install-recommends", mode, "install", "?exact-name(" + id + ")"}, nil
	case "brew":
		return []string{kind, "--formula", "homebrew/core/" + id}, nil
	case "brew-cask":
		return []string{kind, "--cask", "homebrew/cask/" + id}, nil
	}
	return nil, errors.New("本机不支持该包管理器")
}

func packageTask(managers []packageManager, manager, kind, id string) (diagnostics.LocalTask, error) {
	for _, m := range managers {
		if manager != m.ID {
			continue
		}
		if m.Unavailable != "" {
			return diagnostics.LocalTask{}, errors.New(m.Unavailable)
		}
		if m.CheckOnly && kind != "check" {
			return diagnostics.LocalTask{}, errors.New("当前账号只能查询软件版本，客户端不会自动提权")
		}
		args, err := packageArgs(manager, kind, id)
		if err != nil {
			return diagnostics.LocalTask{}, err
		}
		return diagnostics.LocalTask{Kind: kind, Target: manager + "/" + id, Run: func(ctx context.Context) (string, error) {
			return runLocalPackage(ctx, m, kind, id, args)
		}}, nil
	}
	return diagnostics.LocalTask{}, errors.New("所选包管理器在本机不可用")
}

func packageCommand(ctx context.Context, m packageManager, kind string, args []string) *exec.Cmd {
	exe := m.exe
	if m.ID == "apt" && kind == "check" {
		exe = "/usr/bin/dpkg-query"
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.WaitDelay = 3 * time.Second
	switch m.ID {
	case "apt":
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
	case "brew", "brew-cask":
		cmd.Env = append(os.Environ(), "HOMEBREW_NO_INSTALL_UPGRADE=1", "HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_INSTALL_CLEANUP=1")
	}
	return cmd
}

var packageVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,95}$`)

// 只返回能匹配本机选择的软件版本，不公开程序输出和其他软件信息。
func installedVersion(manager, id, out string) string {
	var version string
	switch manager {
	case "apt":
		if f := strings.Fields(out); len(f) == 2 && f[0] == "installed" {
			version = f[1]
		}
	case "winget":
		for line := range strings.SplitSeq(out, "\n") {
			f := strings.Fields(line)
			for i := 1; i+1 < len(f); i++ {
				if f[i] == id {
					if version != "" && version != f[i+1] {
						return ""
					}
					version = f[i+1]
				}
			}
		}
	case "brew", "brew-cask":
		prefix := "homebrew/core/"
		if manager == "brew-cask" {
			prefix = "homebrew/cask/"
		}
		if f := strings.Fields(out); len(f) == 2 && strings.TrimPrefix(f[0], prefix) == id {
			version = f[1]
		}
	}
	if !packageVersion.MatchString(version) || strings.EqualFold(version, "unknown") {
		return ""
	}
	return version
}

func queryPackageVersion(ctx context.Context, m packageManager, id string) (string, error) {
	args, err := packageArgs(m.ID, "check", id)
	if err != nil {
		return "", err
	}
	timeout := 30 * time.Second
	if m.ID == "winget" {
		// WinGet 首次查询时可能先更新软件源索引。
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := packageCommand(ctx, m, "check", args).Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", err
	}
	v := installedVersion(m.ID, id, string(out))
	if v == "" {
		return "", errors.New("未确认版本")
	}
	return v, nil
}

// 仅在随后查到准确版本时，才将 WinGet 报告的已安装或没有可用更新视为成功。
func wingetUnchanged(kind string, code uint32) bool {
	return (kind == "install" && (code == 0x8A150061 || code == 0x8A15010D)) ||
		(kind == "upgrade" && code == 0x8A15002B)
}

func runLocalPackage(ctx context.Context, m packageManager, kind, id string, args []string) (string, error) {
	if kind == "check" {
		v, err := queryPackageVersion(ctx, m, id)
		if err == nil {
			return "已安装版本 " + v, nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return "版本查询超时，请检查本机包管理器和软件源", err
		}
		return "未查到准确的已安装版本，请在本机核对", err
	}
	if m.ID == "apt" && kind == "upgrade" {
		if _, err := queryPackageVersion(ctx, m, id); err != nil {
			return "未确认软件已安装，未执行升级", err
		}
	}
	if err := packageCommand(ctx, m, kind, args).Run(); err != nil {
		var exit *exec.ExitError
		if m.ID == "winget" && errors.As(err, &exit) && wingetUnchanged(kind, uint32(exit.ExitCode())) {
			if v, e := queryPackageVersion(ctx, m, id); e == nil {
				return "已安装版本 " + v + "，本次未变更", nil
			}
		}
		return "包管理器未完成，请在本机检查包标识、软件源、许可和权限", err
	}
	if v, err := queryPackageVersion(ctx, m, id); err == nil {
		return "已安装版本 " + v, nil
	}
	if m.ID == "apt" {
		return "未确认目标包已安装，请检查包名及本机软件源", errors.New("无法确认安装状态")
	}
	return "包管理器处理成功，未能确认安装版本", nil
}
