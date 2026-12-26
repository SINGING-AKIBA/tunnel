package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"time"
)

func (l *lab) waitForRunner(ctx context.Context, r *actionRun) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	poll := time.NewTicker(30 * time.Second)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return errors.New("Linux 联调任务未就绪或已取消")
		case <-poll.C:
			if r.finished(ctx) {
				return errors.New("Linux 任务已结束，请核对上方 Actions 记录")
			}
		case <-tick.C:
			for _, c := range l.broker.Hub().All() {
				if c.ProxyCount() == 3 {
					return nil
				}
			}
		}
	}
}

func runDesktop(ctx context.Context, ref string, launch bool) error {
	if runtime.GOOS != "windows" {
		return errors.New("请在 Windows 电脑上启动")
	}
	if _, err := exec.LookPath("gh"); err != nil {
		return errors.New("需要 GitHub CLI 及仓库的 Actions 和 Secrets 权限")
	}
	relay, err := desktopRelay()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "tunnel-vpn-lab-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var run actionRun
	defer run.stop()
	setup, stop := context.WithTimeout(ctx, 40*time.Second)
	l, err := openLab(setup, dir, relay)
	stop()
	if err != nil {
		return err
	}
	defer l.Close()
	direct := l.startUDP()
	fmt.Println("已创建临时 TCP 和 UDP 映射。正在启动 Linux 服务端…")
	if err := run.dispatch(ctx, l.session, ref); err != nil {
		return err
	}
	setup, stop = context.WithTimeout(ctx, 9*time.Minute)
	defer stop()
	if err = l.waitForRunner(setup, &run); err != nil {
		return err
	}
	run.attached = true
	run.forget()
	home := filepath.Join(dir, "desktop")
	cfg, err := l.session.prepareDesktop(ctx, home)
	if err != nil {
		return err
	}
	fmt.Println("Linux 服务端和临时设备邀请已就绪。仅使用应用代理。")
	fmt.Println("测试目录", home)
	fmt.Println("客户端面板", "http://"+local(cfg.DashboardPort))
	fmt.Println("SOCKS5", cfg.WireGuardProxySOCKS5Addr, "HTTP CONNECT", cfg.WireGuardProxyHTTPAddr)
	fmt.Println("测试站点 https://example.com 和 https://www.microsoft.com")
	fmt.Println("请保持此窗口打开，按 Ctrl+C 提前结束。本次测试最长 40 分钟。")
	timeout := time.NewTimer(40 * time.Minute)
	defer timeout.Stop()
	if launch {
		defer quitDesktop(home, cfg)
		if err := launchDesktop(ctx, home); err != nil {
			return err
		}
		verifyCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go verifyDesktop(verifyCtx, cfg)
	}
	poll := time.NewTicker(5 * time.Second)
	defer poll.Stop()
	pathReported := false
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timeout.C:
			return nil
		case <-direct:
			fmt.Println("临时公网 UDP 映射已双向确认。")
			direct = nil
		case <-poll.C:
			if direct != nil && !pathReported {
				fmt.Println("公网 UDP 未确认，当前使用 Tunnel 的数据报封帧。")
				pathReported = true
			}
			if len(l.broker.Hub().All()) != 0 {
				last = time.Now()
			}
			if time.Since(last) > 45*time.Second {
				return errors.New("Linux 测试连接已断开")
			}
			if _, err := os.Stat(filepath.Join(home, "stop")); err == nil {
				return nil
			}
		}
	}
}

// Only start the packaged desktop in its isolated home. The UAC prompt is
// for the client, never for gh or the public relay account.
func launchDesktop(ctx context.Context, home string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "tunnel-client.exe")); err != nil {
		return errors.New("未找到配套 tunnel-client.exe")
	}
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-Command",
		"$ErrorActionPreference='Stop'; Start-Process -FilePath $env:TUNNEL_LAB_HELPER -ArgumentList @('-client-session',$env:TUNNEL_LAB_SESSION) -Verb RunAs -WindowStyle Hidden")
	cmd.Env = append(os.Environ(), "TUNNEL_LAB_HELPER="+exe, "TUNNEL_LAB_SESSION="+filepath.Base(filepath.Dir(home)))
	if cmd.Run() != nil {
		return errors.New("未启动 Windows 测试客户端，请核对 UAC 和 PowerShell 运行策略")
	}
	for i := 0; i < 60; i++ {
		path := filepath.Join(home, "dashboard-access.txt")
		if _, err := os.Stat(path); err == nil {
			fmt.Println("测试面板凭据保存在本机", path)
			_ = exec.Command("notepad.exe", path).Start()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return errors.New("未等到测试客户端启动，请检查是否以同一 Windows 账户授权")
}

func startLabClient(name string) error {
	if runtime.GOOS != "windows" || !regexp.MustCompile("^tunnel-vpn-lab-[0-9]+$").MatchString(name) {
		return errors.New("无效的测试目录")
	}
	home := filepath.Join(os.TempDir(), name, "desktop")
	cfg := filepath.Join(home, "client.json")
	if _, err := os.Stat(cfg); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(filepath.Dir(exe), "tunnel-client.exe"), "-desktop", "-c", cfg)
	cmd.Env = append(os.Environ(), "TUNNEL_HOME="+home)
	cmd.Dir = home
	err = cmd.Run()
	// Stop this run promptly on normal desktop exit, even if the launcher
	// window is still open. Only the current session watches this marker.
	_ = os.WriteFile(filepath.Join(home, "stop"), nil, 0600)
	return err
}
