// Command tunnel-server 内网穿透服务端。
//
// 用法示例：
//
//	tunnel-server                             # 使用默认配置启动
//	tunnel-server -c server.json              # 指定配置文件
//	tunnel-server -port 7000 -dashboard 7500  # 命令行覆盖
//	tunnel-server -gen-config server.json     # 生成默认配置文件后退出
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"tunnel/internal/config"
	"tunnel/internal/log"
	"tunnel/internal/server"
	"tunnel/internal/util"
)

func main() {
	var (
		configPath  = flag.String("c", "server.json", "配置文件路径")
		genConfig   = flag.Bool("gen-config", false, "生成默认配置文件后退出")
		bindPort    = flag.Int("port", 0, "客户端接入端口（覆盖配置文件）")
		dashPort    = flag.Int("dashboard", 0, "面板端口（覆盖配置文件）")
		dashUser    = flag.String("dashboard-user", "", "面板用户名（覆盖配置文件）")
		dashPwd     = flag.String("dashboard-pwd", "", "面板密码（覆盖配置文件）")
		token       = flag.String("token", "", "客户端接入令牌（覆盖配置文件）")
		logLevel    = flag.String("log-level", "", "日志级别 debug/info/warn/error")
	)
	flag.Parse()

	log.SetTag("server")

	absPath, err := filepath.Abs(*configPath)
	if err != nil {
		absPath = *configPath
	}

	// 生成默认配置
	if *genConfig {
		def := config.DefaultServerConfig()
		def.DashboardPwd = util.RandomToken(8)
		def.Token = util.RandomToken(12)
		if err := config.SaveConfig(absPath, def); err != nil {
			fmt.Fprintf(os.Stderr, "生成配置文件失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("已生成默认服务端配置: %s\n", absPath)
		fmt.Printf("  面板地址 http://127.0.0.1:%d  用户 %s  密码 %s\n", def.DashboardPort, def.DashboardUser, def.DashboardPwd)
		fmt.Printf("  客户端接入令牌 %s\n", def.Token)
		return
	}

	store, err := config.NewStore(absPath, config.DefaultServerConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取配置失败: %v\n", err)
		os.Exit(1)
	}

	// 命令行参数覆盖配置文件
	cfg := store.Get()
	changed := false
	if *bindPort > 0 && *bindPort != cfg.BindPort {
		cfg.BindPort = *bindPort
		changed = true
	}
	if *dashPort > 0 && *dashPort != cfg.DashboardPort {
		cfg.DashboardPort = *dashPort
		changed = true
	}
	if *dashUser != "" && *dashUser != cfg.DashboardUser {
		cfg.DashboardUser = *dashUser
		changed = true
	}
	if *dashPwd != "" && *dashPwd != cfg.DashboardPwd {
		cfg.DashboardPwd = *dashPwd
		changed = true
	}
	if *token != "" && *token != cfg.Token {
		cfg.Token = *token
		changed = true
	}
	if *logLevel != "" && *logLevel != cfg.LogLevel {
		cfg.LogLevel = *logLevel
		changed = true
	}
	if changed {
		if err := store.Set(cfg); err != nil {
			log.Warnf("保存命令行覆盖的配置失败: %v", err)
		}
	}

	cfg = store.Get()
	log.SetLevel(log.ParseLevel(cfg.LogLevel))

	// 配置文件不存在时落盘一份，方便用户后续编辑
	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		if err := config.SaveConfig(absPath, cfg); err != nil {
			log.Warnf("写入默认配置文件失败: %v", err)
		} else {
			log.Infof("已生成默认配置文件 %s", absPath)
		}
	}

	srv := server.New(store)

	// 启动 Web 面板
	dash := server.NewDashboard(srv)
	dashAddr := fmt.Sprintf("%s:%d", cfg.BindAddr, cfg.DashboardPort)
	httpSrv := &http.Server{Addr: dashAddr, Handler: dash.Handler()}
	go func() {
		log.Infof("管理面板已启动: http://127.0.0.1:%d", cfg.DashboardPort)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Errorf("管理面板启动失败: %v", err)
		}
	}()

	// 优雅退出
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run() }()

	banner(cfg)

	select {
	case err := <-errCh:
		if err != nil {
			log.Errorf("服务端运行出错: %v", err)
		}
	case sig := <-sigCh:
		log.Infof("收到信号 %v，正在关闭…", sig)
	}

	srv.Close()
	_ = httpSrv.Close()
}

// banner 启动横幅，提示关键监听信息。
func banner(cfg config.ServerConfig) {
	line := "=============================================================="
	fmt.Println(line)
	fmt.Printf(" Tunnel Server v%s\n", server.Version)
	fmt.Printf(" 客户端接入  %s:%d   （所有隧道流量复用此端口）\n", cfg.BindAddr, cfg.BindPort)
	fmt.Printf(" 管理面板    http://127.0.0.1:%d\n", cfg.DashboardPort)
	if cfg.Token != "" {
		fmt.Printf(" 接入令牌    %s\n", cfg.Token)
	} else {
		fmt.Println(" 接入令牌    (未设置，任意客户端均可接入，生产环境建议配置)")
	}
	if cfg.AllowPorts != "" {
		fmt.Printf(" 允许端口    %s\n", cfg.AllowPorts)
	}
	fmt.Println(line)
}
