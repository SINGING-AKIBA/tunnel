//go:build !linux

package main

import (
	"fmt"
	"os"
)

func serviceCommand(string) int {
	fmt.Fprintln(os.Stderr, "服务管理命令仅支持使用 systemd 的 Linux。")
	return 1
}
