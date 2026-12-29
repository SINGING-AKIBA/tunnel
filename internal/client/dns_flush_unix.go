//go:build !windows

package client

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
)

// 仅由本机面板在用户重新输入密码后调用，不提权，不从 PATH 或任何请求读取参数。
func flushLocalDNS(ctx context.Context) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.CommandContext(ctx, "/usr/bin/resolvectl", "--no-ask-password", "flush-caches")
	case "darwin":
		// 仅向系统解析服务请求清理应答缓存，不清空其他目录服务数据。
		// https://github.com/apple-oss-distributions/mDNSResponder/blob/d89f8d1d0e001b810d6c055aa2a57b768bcf9aa2/mDNSMacOSX/daemon.c
		cmd = exec.CommandContext(ctx, "/usr/bin/killall", "-HUP", "-u", "_mdnsresponder", "mDNSResponder")
	default:
		return errors.New("系统不支持刷新 DNS 缓存")
	}
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	return cmd.Run()
}
