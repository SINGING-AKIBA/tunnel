// Command tunnel-client 内网穿透客户端。
//
// 用法示例：
//
//	tunnel-client                                   # 使用默认配置启动
//	tunnel-client -c client.json                    # 指定配置文件
//	tunnel-client -server 1.2.3.4 -server-port 7000 -token xxx
//	tunnel-client -gen-config -c client.json         # 生成默认配置后退出，已存在则不覆盖
//
// 注意：-gen-config 是布尔开关，配置文件路径要用 -c 指定。
//
// 启动后在浏览器打开 http://127.0.0.1:7400 即可通过面板配置端口映射。
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/log"
	"tunnel/internal/util"
)

// defaultDesktop 是 -desktop 的出厂默认值，由打包工具用
// -ldflags "-X main.defaultDesktop=true" 注入。
//
// 桌面产物是用 -H=windowsgui 构建的：没有控制台窗口，双击若走非桌面分支
// 就只是静默跑在后台，既无窗口也无提示，看起来像「点了没反应」。
// 因此打包版必须默认就是桌面模式（想关掉仍可传 -desktop=false）。
var defaultDesktop = "false"

func ensureDashboardCredentials(cfg *config.ClientConfig) (bool, error) {
	missingUser := strings.TrimSpace(cfg.DashboardUser) == ""
	if missingUser {
		cfg.DashboardUser = config.DefaultClientConfig().DashboardUser
	}
	if cfg.DashboardPwd != "" {
		return missingUser, nil
	}
	password, err := util.SecureRandomToken(8)
	if err != nil {
		return false, err
	}
	cfg.DashboardPwd = password
	return true, nil
}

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
		desktop    = flag.Bool("desktop", defaultDesktop == "true", "桌面模式：启动后自动打开面板，已有实例时只打开面板")
		autostart  = flag.String("autostart", "", "开机自启：install 或 uninstall")
	)
	flag.Parse()
	if err := waitForPreviousDesktop(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	log.SetTag("client")

	// 未显式指定 -c 时，所有平台统一使用当前用户的数据目录。
	// 这样从只读安装目录或桌面快捷方式启动时，也不会尝试写入程序所在目录。
	explicitConfig := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "c" {
			explicitConfig = true
		}
	})
	if !explicitConfig {
		*configPath = filepath.Join(client.ConfigDir(), "client.json")
	}

	absPath, err := filepath.Abs(*configPath)
	if err != nil {
		absPath = *configPath
	}

	if *autostart != "" {
		if err := setAutostart(*autostart, absPath); err != nil {
			fmt.Fprintf(os.Stderr, "设置开机自启失败: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *genConfig {
		if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "创建配置目录失败: %v\n", err)
			os.Exit(1)
		}
		def := config.DefaultClientConfig()
		def.DashboardPwd, err = util.SecureRandomToken(8)
		if err != nil {
			fmt.Fprintf(os.Stderr, "生成面板密码失败: %v\n", err)
			os.Exit(1)
		}
		// 绝不覆盖已存在的配置：里面可能已经配好了端口映射
		if _, err := os.Stat(absPath); err == nil {
			fmt.Fprintf(os.Stderr, "配置已存在，未覆盖: %s\n"+
				"要重新生成请先删除该文件，或用 -c 指定另一个路径\n", absPath)
			os.Exit(1)
		}
		if err := config.SaveConfig(absPath, def); err != nil {
			fmt.Fprintf(os.Stderr, "生成配置文件失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("已生成默认客户端配置: %s\n", absPath)
		fmt.Printf("  面板地址 http://127.0.0.1:%d  用户 %s  密码 %s\n",
			def.DashboardPort, def.DashboardUser, def.DashboardPwd)
		return
	}

	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "创建配置目录失败: %v\n", err)
		os.Exit(1)
	}
	_, statErr := os.Stat(absPath)
	firstDesktopLaunch := *desktop && os.IsNotExist(statErr) && !explicitConfig &&
		*dashPwd == "" && *dashUser == "" && *token == "" && *serverAddr == "" && *serverPort == 0 &&
		os.Getenv("TUNNEL_NO_BROWSER") == ""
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
	if strings.TrimSpace(*dashUser) != "" && *dashUser != cfg.DashboardUser {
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
	firstDesktopLaunch = firstDesktopLaunch && cfg.DashboardPwd == ""
	credentialsChanged, err := ensureDashboardCredentials(&cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "生成面板密码失败: %v\n", err)
		os.Exit(1)
	}
	if credentialsChanged {
		if err := store.Set(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "保存面板登录信息失败: %v\n", err)
			os.Exit(1)
		}
	}
	log.SetLevel(log.ParseLevel(cfg.LogLevel))

	if *desktop {
		if closer, err := setupDesktopLog(client.ConfigDir()); err != nil {
			log.Warnf("日志文件初始化失败: %v", err)
		} else {
			defer closer()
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

	cli := client.New(store)

	// 启动本地 Web 面板。由本进程先占住端口：既能在端口冲突时给出明确提示，
	// 也顺带成为桌面模式的「单实例锁」——第二次双击只会打开已有面板。
	dash := client.NewDashboard(cli)
	if *desktop && !explicitConfig {
		enableDesktopElevation(dash)
	}
	var httpSrv *http.Server
	panelURL := ""

	// 桌面模式：上次启动登记的面板端口若还活着，说明本机已有实例
	if *desktop {
		if url, ok := runningPanelURL(client.ConfigDir()); ok {
			log.Infof("本机已有客户端实例在运行，打开它的面板 %s", url)
			if os.Getenv("TUNNEL_NO_BROWSER") != "1" {
				if err := openBrowser(url); err != nil {
					log.Errorf("打开浏览器失败: %v", err)
				}
			}
			return
		}
	}

	panelLn, existing, panelErr := listenPanel(cfg.DashboardPort, *desktop)
	switch {
	case panelLn != nil:
		panelURL = "http://" + panelLn.Addr().String()
		access := cfg
		access.DashboardPort = panelLn.Addr().(*net.TCPAddr).Port
		if err := client.WriteDashboardAccessInfo(access); err != nil {
			log.Warnf("保存本地面板登录信息失败: %v", err)
		} else {
			log.Infof("本地面板登录信息已写入: %s", filepath.Join(client.ConfigDir(), "dashboard-access.txt"))
		}
		if *desktop {
			rememberPanelURL(client.ConfigDir(), panelLn.Addr().String())
		}
		httpSrv = &http.Server{Handler: dash.Handler()}
		go func() {
			log.Infof("本地管理面板已启动: %s", panelURL)
			if err := httpSrv.Serve(panelLn); err != nil && err != http.ErrServerClosed {
				log.Errorf("本地管理面板启动失败: %v", err)
			}
		}()

	case existing:
		log.Infof("本机已有客户端实例在运行，打开它的面板")
		if os.Getenv("TUNNEL_NO_BROWSER") != "1" {
			if err := openBrowser(fmt.Sprintf("http://127.0.0.1:%d", cfg.DashboardPort)); err != nil {
				log.Errorf("打开浏览器失败: %v", err)
			}
		}
		return

	default:
		log.Errorf("本地管理面板未启动: %v（隧道功能不受影响）", panelErr)
		if *desktop {
			return
		}
	}

	// 客户端主循环（自带断线重连）
	if *desktop {
		go cli.RunDesktop()
	} else {
		go cli.Run()
	}

	if *desktop && os.Getenv("TUNNEL_NO_BROWSER") != "1" {
		target := panelURL
		if firstDesktopLaunch {
			if url, err := dash.FirstLaunchURL(panelLn.Addr().(*net.TCPAddr)); err == nil {
				target = url
			} else {
				log.Warnf("生成首次登录链接失败，请使用本地面板密码登录")
			}
		}
		if err := openBrowser(target); err != nil {
			log.Errorf("打开浏览器失败: %v，请手动访问 %s", err, panelURL)
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	banner(cfg, panelURL)

	sig := <-sigCh
	log.Infof("收到信号 %v，正在关闭…", sig)
	cli.Close()
	if httpSrv != nil {
		_ = httpSrv.Close()
	}
}

// banner 启动横幅。panelURL 为空表示面板没起来（端口冲突且非桌面模式）。
func banner(cfg config.ClientConfig, panelURL string) {
	if panelURL == "" {
		panelURL = "(未启动)"
	}
	line := "=============================================================="
	fmt.Println(line)
	fmt.Printf(" Tunnel Client v%s\n", client.Version)
	fmt.Printf(" 服务端      %s:%d\n", cfg.ServerAddr, cfg.ServerPort)
	fmt.Printf(" 本地面板    %s\n", panelURL)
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
