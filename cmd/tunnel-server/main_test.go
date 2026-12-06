package main

import (
	"context"
	"errors"
	"flag"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
)

func TestServerRuntimeFailureExitCode(t *testing.T) {
	if path := os.Getenv("TUNNEL_TEST_RUNTIME_FAILURE_CONFIG"); path != "" {
		flag.CommandLine = flag.NewFlagSet("tunnel-server", flag.ExitOnError)
		os.Args = []string{"tunnel-server", "-c", path}
		main()
		os.Exit(0)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	cfg := config.DefaultServerConfig()
	cfg.BindAddr = "127.0.0.1"
	cfg.BindPort = listener.Addr().(*net.TCPAddr).Port
	cfg.DashboardAddr = "127.0.0.1"
	cfg.DashboardPort = 0
	cfg.Token = "test-only-token"
	cfg.DashboardPwd = "test-only-password"
	path := filepath.Join(t.TempDir(), "server.json")
	if err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServerRuntimeFailureExitCode$")
	cmd.Env = append(os.Environ(), "TUNNEL_TEST_RUNTIME_FAILURE_CONFIG="+path)
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("运行失败退出码应为 1，实际错误: %v", err)
	}
	if !strings.Contains(string(output), "监听客户端端口") {
		t.Fatal("未观察到预期的控制端口监听错误")
	}
}
