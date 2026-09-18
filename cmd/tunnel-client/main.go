// Command tunnel-client 内网穿透客户端。
//
// 用法示例：
//
//	tunnel-client                                   # 使用默认配置启动
//	tunnel-client -c client.json                    # 指定配置文件
//	tunnel-client -server 1.2.3.4 -server-port 7000 -token xxx
//	tunnel-client -gen-config client.json           # 生成默认配置文件后退出
//
// 启动后在浏览器打开 http://127.0.0.1:7400 即可通过面板配置端口映射。
package main

import (
	crand "crypto/rand"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/log"
)

func main() {
	var (
		configPath = flag.String("c", "client.json", "配置文件路径")
		genConfig  = flag.Bool("gen-config", false, "生成默认配置文件后退出")
		serverAddr = flag.String("server", "", "服务端地址（覆盖配置文件）")
		serverPort = flag.Int("server-port", 0, "服务端接入端口（覆盖配置文件）")
		token      = flag.String("token", "", "接入令牌（覆盖配置文件）")
		dashPort   = flag.Int("dashboard", 0, "本地面板端口（覆盖配置文件）")
		dashUser   = flag.String("dashboard-user", "", "面板用户名（覆盖配置文件）")
		dashPwd    = flag.String("dashboard-pwd", "", "面板密码（覆盖配置文件）")
		logLevel   = flag.String("log-level", "", "日志级别 debug/info/warn/error")
	)
	flag.Parse()

	log.SetTag("client")

	absPath, err := filepath.Abs(*configPath)
	if err != nil {
		absPath = *configPath
	}

	if *genConfig {
		def := config.DefaultClientConfig()
		def.DashboardPwd = randomPwd()
		if err := config.SaveConfig(absPath, def); err != nil {
			fmt.Fprintf(os.Stderr, "生成配置文件失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("已生成默认客户端配置: %s\n", absPath)
		fmt.Printf("  面板地址 http://127.0.0.1:%d  用户 %s  密码 %s\n",
			def.DashboardPort, def.DashboardUser, def.DashboardPwd)
		return
	}

	store, err := config.NewStore(absPath, config.DefaultClientConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取配置失败: %v\n", err)
		os.Exit(1)
	}

	// 命令行参数覆盖配置文件
	cfg := store.Get()
	changed := false
	if *serverAddr != "" && *serverAddr != cfg.ServerAddr {
		cfg.ServerAddr = *serverAddr
		changed = true
	}
	if *serverPort > 0 && *serverPort != cfg.ServerPort {
		cfg.ServerPort = *serverPort
		changed = true
	}
	if *token != "" && *token != cfg.Token {
		cfg.Token = *token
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

	cli := client.New(store)

	// 启动本地 Web 面板
	dash := client.NewDashboard(cli)
	dashAddr := fmt.Sprintf("127.0.0.1:%d", cfg.DashboardPort)
	httpSrv := &http.Server{Addr: dashAddr, Handler: dash.Handler()}
	go func() {
		log.Infof("本地管理面板已启动: http://%s", dashAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Errorf("本地管理面板启动失败: %v", err)
		}
	}()

	// 客户端主循环（自带断线重连）
	go cli.Run()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	banner(cfg)

	sig := <-sigCh
	log.Infof("收到信号 %v，正在关闭…", sig)
	cli.Close()
	_ = httpSrv.Close()
}

// banner 启动横幅。
func banner(cfg config.ClientConfig) {
	line := "=============================================================="
	fmt.Println(line)
	fmt.Printf(" Tunnel Client v%s\n", client.Version)
	fmt.Printf(" 服务端      %s:%d\n", cfg.ServerAddr, cfg.ServerPort)
	fmt.Printf(" 本地面板    http://127.0.0.1:%d\n", cfg.DashboardPort)
	if len(cfg.Proxies) == 0 {
		fmt.Println(" 端口映射    (未配置，请在面板中添加)")
	} else {
		fmt.Printf(" 端口映射    %d 条\n", len(cfg.Proxies))
		for _, p := range cfg.Proxies {
			if p == nil {
				continue
			}
			state := "停用"
			if p.Enabled {
				state = "启用"
			}
			fmt.Printf("   · [%s] %s %s:%d -> 远端端口 %d\n",
				state, p.Type, orDefault(p.LocalIP, "127.0.0.1"), p.LocalPort, p.RemotePort)
		}
	}
	fmt.Println(line)
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// randomPwd 生成一个短随机密码，避免默认口令长期不变。
func randomPwd() string {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	b := make([]byte, 8)
	if _, err := crand.Read(b); err != nil {
		return "admin123"
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}
