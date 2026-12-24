// Command tunnel-server 内网穿透服务端。
//
// 用法示例：
//
//	tunnel-server                             # 使用默认配置启动（首次会随机生成令牌与面板口令）
//	tunnel-server -c server.json              # 指定配置文件
//	tunnel-server -port 7000 -dashboard 7500  # 命令行覆盖
//	tunnel-server -gen-config -c server.json  # 生成默认配置（随机口令）后退出，已存在则不覆盖
//	tunnel-server -setup-wireguard -c server.json -wireguard-host vpn.example.com # 为现有配置启用 WireGuard
//
//	tunnel-server install                     # Linux 安装并启用 systemd 服务
//	tunnel-server start|stop|restart|status   # 管理已安装的服务
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/log"
	"tunnel/internal/server"
	"tunnel/internal/util"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "用法: tunnel-server [选项]\nLinux 服务管理: tunnel-server install|start|stop|restart|status")
		flag.PrintDefaults()
	}
	var (
		configPath     = flag.String("c", "server.json", "配置文件路径")
		genConfig      = flag.Bool("gen-config", false, "生成默认配置文件后退出")
		wireguardHost  = flag.String("wireguard-host", "", "与 -gen-config 或 -setup-wireguard 一起使用：填写客户端可访问的域名或 IP")
		setupWireGuard = flag.Bool("setup-wireguard", false, "为现有服务端配置启用 WireGuard；需同时指定 -wireguard-host")
		bindPort       = flag.Int("port", 0, "客户端接入端口（覆盖配置文件）")
		dashPort       = flag.Int("dashboard", 0, "面板端口（覆盖配置文件）")
		dashUser       = flag.String("dashboard-user", "", "面板用户名（覆盖配置文件）")
		dashPwd        = flag.String("dashboard-pwd", "", "面板密码（覆盖配置文件）")
		token          = flag.String("token", "", "客户端接入令牌（覆盖配置文件）")
		logLevel       = flag.String("log-level", "", "日志级别 debug/info/warn/error")
	)
	flag.Parse()
	if flag.NArg() != 0 {
		if len(os.Args) != 2 {
			flag.Usage()
			os.Exit(2)
		}
		switch flag.Arg(0) {
		case "install", "start", "stop", "restart", "status":
			os.Exit(serviceCommand(flag.Arg(0)))
		default:
			flag.Usage()
			os.Exit(2)
		}
	}
	if *wireguardHost != "" && !*genConfig && !*setupWireGuard {
		fmt.Fprintln(os.Stderr, "-wireguard-host 需要与 -gen-config 或 -setup-wireguard 一起使用")
		os.Exit(2)
	}
	if *genConfig && *setupWireGuard {
		fmt.Fprintln(os.Stderr, "-gen-config 与 -setup-wireguard 不能同时使用")
		os.Exit(2)
	}
	if *setupWireGuard && *wireguardHost == "" {
		fmt.Fprintln(os.Stderr, "-setup-wireguard 必须同时指定 -wireguard-host")
		os.Exit(2)
	}

	log.SetTag("server")

	absPath, err := filepath.Abs(*configPath)
	if err != nil {
		absPath = *configPath
	}

	// 为已有服务端配置启用 WireGuard。该操作保留原有全局令牌、面板凭据、
	// 控制 TLS 身份和状态文件；必须先停止正在运行的服务。
	if *setupWireGuard {
		if _, err := os.Stat(absPath); err != nil {
			fmt.Fprintf(os.Stderr, "读取现有配置失败: %v\n请先使用 -gen-config 创建配置文件\n", err)
			os.Exit(1)
		}
		store, err := config.NewStore(absPath, config.DefaultServerConfig)
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取配置失败: %v\n", err)
			os.Exit(1)
		}
		previous := store.Get()
		statePathWasMissing := previous.WireGuardStatePath == ""
		updated, err := setupExistingWireGuardConfig(absPath, *wireguardHost, previous)
		if err != nil {
			fmt.Fprintf(os.Stderr, "初始化 WireGuard 配置失败: %v\n", err)
			os.Exit(1)
		}
		if err := store.Set(updated); err != nil {
			fmt.Fprintf(os.Stderr, "保存 WireGuard 配置失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("已为现有服务端配置启用 WireGuard: %s\n", absPath)
		fmt.Printf("  接口 %s  Endpoint %s  WAN %s  UDP %d\n", updated.WireGuardInterface, updated.WireGuardEndpoint, updated.WireGuardWANInterface, updated.WireGuardListenPort)
		fmt.Println("  原有 Token、面板凭据、控制 TLS 路径和已配置的 WireGuard 状态路径均已保留。")
		if statePathWasMissing {
			fmt.Println("  注意：原配置没有 wireguardStatePath，之前的邀请/设备状态未持久化；重启后请重新生成邀请码。")
		}
		fmt.Println("  请启动服务并确认 TCP 控制端口与 WireGuard UDP 端口已在防火墙/云安全组放行。")
		return
	}

	// 生成默认配置
	if *genConfig {
		def := config.DefaultServerConfig()
		def.DashboardPwd, err = util.SecureRandomToken(8)
		if err != nil {
			fmt.Fprintf(os.Stderr, "生成面板密码失败: %v\n", err)
			os.Exit(1)
		}
		def.Token, err = util.SecureRandomToken(12)
		if err != nil {
			fmt.Fprintf(os.Stderr, "生成接入令牌失败: %v\n", err)
			os.Exit(1)
		}
		// 绝不覆盖已存在的配置：token 一旦被换掉，所有已接入的客户端都会连不上
		if _, err := os.Lstat(absPath); err == nil {
			fmt.Fprintf(os.Stderr, "配置已存在，未覆盖: %s\n"+
				"要重新生成请先删除该文件，或用 -c 指定另一个路径\n", absPath)
			os.Exit(1)
		}
		var saveErr error
		if *wireguardHost != "" {
			saveErr = initializeWireGuardConfig(absPath, *wireguardHost, def)
		} else {
			saveErr = config.SaveConfig(absPath, def)
		}
		if saveErr != nil {
			fmt.Fprintf(os.Stderr, "生成配置文件失败: %v\n", saveErr)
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

	// 空口令一律补成随机值。空 Token 会让服务端的令牌校验整个短路
	// （见 server.handleLogin 的 cfg.Token != "" 前置条件），
	// 等于把公网服务器变成任何人可用的开放端口转发器。
	generated := false
	if cfg.Token == "" {
		cfg.Token, err = util.SecureRandomToken(12)
		if err != nil {
			fmt.Fprintf(os.Stderr, "生成接入令牌失败: %v\n", err)
			os.Exit(1)
		}
		generated = true
	}
	if cfg.DashboardPwd == "" {
		cfg.DashboardPwd, err = util.SecureRandomToken(8)
		if err != nil {
			fmt.Fprintf(os.Stderr, "生成面板密码失败: %v\n", err)
			os.Exit(1)
		}
		generated = true
	}
	if cfg.DashboardAddr == "" {
		// 老配置里没有这个字段；空字符串会绑成 :7500（全网卡）
		cfg.DashboardAddr = "127.0.0.1"
		generated = true
	}
	if generated {
		if err := store.Set(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "保存安全凭据失败: %v\n", err)
			os.Exit(1)
		}
	}

	// 配置文件不存在时落盘一份，方便用户后续编辑
	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		if err := config.SaveConfig(absPath, cfg); err != nil {
			log.Warnf("写入默认配置文件失败: %v", err)
		} else {
			log.Infof("已生成默认配置文件 %s", absPath)
		}
	}

	srv := server.New(store)

	// 启动 Web 面板。先自己 Listen：端口冲突要明确报出来，
	// 且面板地址与客户端接入地址解耦，默认只监听本机。
	dash := server.NewDashboard(srv)
	dashAddr := net.JoinHostPort(cfg.DashboardAddr, strconv.Itoa(cfg.DashboardPort))
	httpSrv := &http.Server{
		Handler: dash.Handler(),
		// 面板是公网可达的 HTTP 入口，没有超时的话一条 Slowloris 连接
		// 就能永久占住一个 fd，攒够 fd 上限整个服务端连客户端都接不进来。
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	panelURL := ""
	if ln, err := net.Listen("tcp", dashAddr); err != nil {
		log.Errorf("管理面板监听 %s 失败: %v（隧道功能不受影响）", dashAddr, err)
	} else {
		panelURL = "http://" + ln.Addr().String()
		go func() {
			log.Infof("管理面板已启动: %s", panelURL)
			if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
				log.Errorf("管理面板启动失败: %v", err)
			}
		}()
	}

	// 优雅退出
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run() }()

	banner(cfg, panelURL)

	exitCode := 0
	select {
	case err := <-errCh:
		if err != nil {
			log.Errorf("服务端运行出错: %v", err)
			exitCode = 1
		}
	case sig := <-sigCh:
		log.Infof("收到信号 %v，正在关闭…", sig)
	}

	srv.Close()
	_ = httpSrv.Close()
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

// banner 启动横幅，提示关键监听信息。panelURL 为空表示面板没起来。
func banner(cfg config.ServerConfig, panelURL string) {
	if panelURL == "" {
		panelURL = "(未启动)"
	}
	line := "=============================================================="
	fmt.Println(line)
	fmt.Printf(" Tunnel Server v%s\n", server.Version)
	fmt.Printf(" 客户端接入  %s:%d   （所有隧道流量复用此端口）\n", cfg.BindAddr, cfg.BindPort)
	fmt.Printf(" 管理面板    %s\n", panelURL)
	fmt.Println(" 接入令牌和面板密码请在服务端配置文件中查看")
	if cfg.WireGuardInterface == "" {
		fmt.Println(" WireGuard 数据面 未启用（当前普通用户邀请码注册不可用）")
	} else {
		fmt.Printf(" WireGuard 配置 接口 %s  Endpoint %s  UDP %d\n", cfg.WireGuardInterface, cfg.WireGuardEndpoint, cfg.WireGuardListenPort)
	}
	if cfg.AllowPorts != "" {
		fmt.Printf(" 允许端口    %s\n", cfg.AllowPorts)
	} else {
		fmt.Println(" 允许端口    (未限制，客户端可申请 1-65535 任意端口)")
	}
	if cfg.VhostHTTPPort == 0 && cfg.VhostHTTPSPort == 0 {
		fmt.Println(" 域名路由    (未启用，需要时在配置里设 vhostHttpPort/vhostHttpsPort)")
	}
	fmt.Println(line)
}
