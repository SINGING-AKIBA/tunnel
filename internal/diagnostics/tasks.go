// Package diagnostics 提供固定的只读诊断。调用方不能指定程序、参数或文件路径。
package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"
)

const maxOutput = 64 << 10

var Tasks = map[string]string{
	"get_system_health": "查看本机时间、系统运行时间和物理内存总量",
	"get_system_info":   "查看主机名、系统、架构和逻辑 CPU 数",
	"get_disk_usage":    "查看本地磁盘空间",
	"list_processes":    "查看进程 ID 和程序名，不包含命令行参数",
}

type Result struct {
	Output    string `json:"output"`
	Truncated bool   `json:"truncated"`
}

func run(ctx context.Context, name string) (Result, error) {
	var out string
	var err error
	switch name {
	case "get_system_health":
		var uptime time.Duration
		var total uint64
		uptime, total, err = systemHealth()
		out = fmt.Sprintf("本机时间 %s\n运行时间 %s\n物理内存 %d MiB", time.Now().Format(time.RFC3339), uptime.Truncate(time.Second), total>>20)
	case "get_system_info":
		var host string
		host, err = os.Hostname()
		out = fmt.Sprintf("主机名 %s\n系统 %s\n架构 %s\n逻辑 CPU %d", host, runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	case "get_disk_usage", "list_processes":
		out, err = platformTask(ctx, name)
	default:
		return Result{}, errors.New("未授权的任务")
	}
	if err != nil {
		return Result{}, err
	}
	if len(out) > maxOutput {
		return Result{Output: out[:maxOutput], Truncated: true}, nil
	}
	return Result{Output: out}, ctx.Err()
}
