//go:build windows

package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/windows"
	"tunnel/internal/client"
)

var waitForDesktop = flag.Uint("wait-desktop-pid", 0, "等待上一桌面实例正常退出")

func waitForPreviousDesktop() error {
	if *waitForDesktop == 0 {
		return nil
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(*waitForDesktop))
	if err == windows.ERROR_INVALID_PARAMETER {
		return nil // 原实例已退出
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	status, err := windows.WaitForSingleObject(h, 30000)
	if err != nil {
		return err
	}
	if status != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("原客户端仍在关闭，请稍后以管理员身份重试")
	}
	return nil
}

func enableDesktopElevation(d *client.Dashboard) {
	if windows.GetCurrentProcessToken().IsElevated() || os.Getenv("TUNNEL_HOME") != "" {
		return
	}
	// 只为同一账户的分离令牌提供快捷重启。其他管理员账户无法解开本机用户的 DPAPI 密钥。
	linked, err := windows.GetCurrentProcessToken().GetLinkedToken()
	if err != nil {
		return
	}
	linked.Close()
	exe, err := os.Executable()
	if err != nil {
		return
	}
	d.EnableElevation(func() error {
		verb, _ := windows.UTF16PtrFromString("runas")
		path, err := windows.UTF16PtrFromString(exe)
		if err != nil {
			return err
		}
		args, _ := windows.UTF16PtrFromString("-desktop -wait-desktop-pid " + strconv.Itoa(os.Getpid()))
		return windows.ShellExecute(0, verb, path, args, nil, windows.SW_SHOWNORMAL)
	})
}
