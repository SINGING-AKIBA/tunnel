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

func TestServerCommandProcess(t *testing.T) {
	if os.Getenv("TUNNEL_TEST_SERVER_COMMAND") != "1" {
		return
	}
	os.Args = append([]string{"tunnel-server"}, flag.Args()...)
	flag.CommandLine = flag.NewFlagSet("tunnel-server", flag.ExitOnError)
	main()
	os.Exit(0)
}

func runServerCommand(t *testing.T, path string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServerCommandProcess$", "--", "-c", path)
	cmd.Dir = filepath.Dir(path)
	cmd.Args = append(cmd.Args, args...)
	cmd.Env = append(os.Environ(), "TUNNEL_TEST_SERVER_COMMAND=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	return string(output), err
}

func TestServiceCommandRejectsMixedArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	for _, action := range []string{"start", "stop", "restart", "status", "install", "statuz"} {
		out, err := runServerCommand(t, path, action)
		if err == nil || !strings.Contains(out, "install|start|stop|restart|status") {
			t.Fatalf("unexpected result for -c path %s: %v %s", action, err, out)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid command must not create server configuration")
		}
	}
}

func savedServerConfig(t *testing.T, path string) config.ServerConfig {
	t.Helper()
	store, err := config.NewStore(path, config.DefaultServerConfig)
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.Get()
	if cfg.Token == "" || cfg.DashboardPwd == "" {
		t.Fatal("未保存接入令牌和面板密码")
	}
	return cfg
}

func TestServerGenerateConfigPrintsCredentialsOnlyOnSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	output, err := runServerCommand(t, path, "-gen-config")
	if err != nil {
		t.Fatal(err)
	}
	cfg := savedServerConfig(t, path)
	if !strings.Contains(output, cfg.Token) || !strings.Contains(output, cfg.DashboardPwd) {
		t.Fatal("显式生成配置时应向管理员显示新凭据")
	}
	output, err = runServerCommand(t, path, "-gen-config")
	if err == nil || !strings.Contains(output, "配置已存在") {
		t.Fatal("应拒绝覆盖现有配置")
	}
	if strings.Contains(output, cfg.Token) || strings.Contains(output, cfg.DashboardPwd) {
		t.Fatal("拒绝覆盖配置时不应显示已有凭据")
	}
}

func TestServerRuntimeFailureExitCode(t *testing.T) {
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
	path := filepath.Join(t.TempDir(), "server.json")
	if err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}

	// 首次启动补齐空凭据，后续重启沿用。两次启动都经过真实的横幅和错误日志。
	for i := 0; i < 2; i++ {
		output, err := runServerCommand(t, path)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			t.Fatalf("运行失败退出码应为 1，实际错误: %v", err)
		}
		if !strings.Contains(output, "Tunnel Server v") || !strings.Contains(output, "监听客户端端口") {
			t.Fatal("未观察到启动横幅和预期的控制端口监听错误")
		}
		saved := savedServerConfig(t, path)
		if strings.Contains(output, saved.Token) || strings.Contains(output, saved.DashboardPwd) {
			t.Errorf("第 %d 次启动日志泄露了服务端凭据", i+1)
		}
		if i != 0 && (saved.Token != cfg.Token || saved.DashboardPwd != cfg.DashboardPwd) {
			t.Fatal("重启不应更换服务端凭据")
		}
		cfg = saved
	}
}
