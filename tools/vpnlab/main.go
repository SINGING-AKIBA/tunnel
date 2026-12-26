package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	runner := flag.Bool("runner", false, "receive the temporary test handoff in a GitHub-hosted Linux job")
	desktop := flag.Bool("desktop", false, "使用当前 Windows 的 Tunnel 映射凭据启动临时应用代理联调")
	prepare := flag.Bool("prepare-only", false, "准备独立的测试配置，不启动图形客户端")
	ref := flag.String("ref", "master", "已包含联调工作流的分支")
	sessionDir := flag.String("client-session", "", "启动指定临时会话的 Windows 客户端")
	flag.Parse()
	if *sessionDir != "" {
		if err := startLabClient(*sessionDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *runner == *desktop {
		flag.Usage()
		return
	}
	if err := run(*runner, *ref, !*prepare); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(runner bool, ref string, launch bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !runner {
		return runDesktop(ctx, ref, launch)
	}
	ctx, limit := context.WithTimeout(ctx, 42*time.Minute)
	defer limit()
	return runLinux(ctx, os.Stdin)
}
