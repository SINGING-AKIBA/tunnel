package main

// 桌面模式支持：打开系统浏览器、单实例探测、日志落盘、开机自启。
//
// 设计要点：不引入任何第三方依赖，也不使用 cgo —— macOS 上的原生窗口/托盘
// 都要 cgo（必须在 Mac 上构建），而纯 Go 的 WebView2 又只支持 Windows。
// 因此桌面版就是「后台常驻 + 内嵌 Web 面板 + 系统默认浏览器」，
// 这样才能在 Windows 上一条命令交叉编译出两个平台的产物。

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"tunnel/internal/log"
)

// openBrowser 用系统默认浏览器打开面板。
// 设置 TUNNEL_NO_BROWSER=1 时只打印地址（无头环境/自动化用）。
func openBrowser(url string) error {
	if os.Getenv("TUNNEL_NO_BROWSER") != "" {
		fmt.Println("面板地址:", url)
		return nil
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		// rundll32 是 GUI 子系统程序，不会闪出黑色控制台窗口
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}

// panelAlive 探测某端口上是否已有本程序的客户端面板在跑。
// /api/ping 是唯一无需登录的接口，其它软件不会返回这个标识，
// 据此把「同一客户端的第二次双击」和「端口被别的软件占用」区分开。
func panelAlive(addr string) bool {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://" + addr + "/api/ping")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var body struct {
		App string `json:"app"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return false
	}
	return body.App == "tunnel-client"
}

// listenPanel 为面板申请监听端口。
//
// 返回 existing=true 表示该端口上已有一个本程序实例（调用方应打开它的面板后退出）。
// 桌面模式下端口被其它软件占用时自动向后找空闲端口，避免双击后毫无反应；
// 非桌面模式保持原行为：报错但隧道照常运行。
func listenPanel(preferred int, desktop bool) (ln net.Listener, existing bool, err error) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(preferred))
	if ln, err = net.Listen("tcp", addr); err == nil {
		return ln, false, nil
	}
	if !desktop {
		return nil, false, err
	}
	if panelAlive(addr) {
		return nil, true, nil
	}
	for p := preferred + 1; p <= preferred+20 && p <= 65535; p++ {
		a := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
		if ln, err := net.Listen("tcp", a); err == nil {
			log.Warnf("面板端口 %d 被占用，改用 %s", preferred, a)
			return ln, false, nil
		}
	}
	return nil, false, fmt.Errorf("面板端口 %d 及其后 20 个端口都被占用", preferred)
}

// ============================================================
// 单实例登记
// ============================================================
//
// 面板端口被别的软件占用时桌面模式会自动换端口，光靠「探测配置里的端口」
// 就找不到已经在跑的实例了。因此把实际端口记在数据目录里，下次启动先看这里。

// panelHintPath 记录面板实际端口的文件路径。
func panelHintPath(dir string) string { return filepath.Join(dir, ".panel") }

// runningPanelURL 读取登记端口并确认上面确实是本程序的面板。
func runningPanelURL(dir string) (string, bool) {
	data, err := os.ReadFile(panelHintPath(dir))
	if err != nil {
		return "", false
	}
	addr := strings.TrimSpace(string(data))
	if addr == "" || !panelAlive(addr) {
		return "", false
	}
	return "http://" + addr, true
}

// rememberPanelURL 记下面板实际端口，供下次启动判断是否已有实例。
func rememberPanelURL(dir, addr string) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	_ = os.WriteFile(panelHintPath(dir), []byte(addr), 0o644)
}

// setupDesktopLog 桌面模式下把日志同时写入文件。
// Windows 桌面版用 -H=windowsgui 构建，没有控制台窗口，出问题只能靠这个文件排查。
func setupDesktopLog(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "client.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	// Windows GUI 未必有可写的 stdout。MultiWriter 遇到第一个错误就停止。
	log.SetOutput(io.MultiWriter(f, os.Stdout))
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		log.Warnf("无法记录桌面程序崩溃信息: %v", err)
	}
	log.Infof("日志文件 %s", path)
	return func() {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
		_ = f.Close()
	}, nil
}

// ============================================================
// 开机自启
// ============================================================

const (
	autostartName  = "TunnelClient"
	autostartLabel = "com.tunnel.client"
)

// autostartInstall 注册开机自启：Windows 写 HKCU Run 键，macOS 写 LaunchAgent。
func autostartInstall(exePath, configPath string) error {
	switch runtime.GOOS {
	case "windows":
		// 注意不能用 %q，Go 会把路径中的反斜杠转义成 \\，注册表里就成了错路径
		val := `"` + exePath + `" -c "` + configPath + `" -desktop`
		return exec.Command("reg", "add",
			`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			"/v", autostartName, "/t", "REG_SZ", "/d", val, "/f").Run()

	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		dir := filepath.Join(home, "Library", "LaunchAgents")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		path := filepath.Join(dir, autostartLabel+".plist")
		plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + autostartLabel + `</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + xmlEscape(exePath) + `</string>
    <string>-c</string><string>` + xmlEscape(configPath) + `</string>
    <string>-desktop</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
`
		if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
			return err
		}
		// 立即生效；失败不致命，下次登录照样会按 RunAtLoad 启动
		_ = exec.Command("launchctl", "load", "-w", path).Run()
		return nil
	}
	return fmt.Errorf("当前系统 %s 暂不支持开机自启", runtime.GOOS)
}

// autostartUninstall 取消开机自启。
func autostartUninstall() error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("reg", "delete",
			`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			"/v", autostartName, "/f").Run()

	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		path := filepath.Join(home, "Library", "LaunchAgents", autostartLabel+".plist")
		_ = exec.Command("launchctl", "unload", "-w", path).Run()
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return fmt.Errorf("当前系统 %s 暂不支持开机自启", runtime.GOOS)
}

// setAutostart 供 -autostart 命令行开关调用。
func setAutostart(action, configPath string) error {
	if action == "uninstall" {
		if err := autostartUninstall(); err != nil {
			return err
		}
		fmt.Println("已关闭开机自启")
		return nil
	}
	if action != "install" {
		return fmt.Errorf("-autostart 只支持 install 或 uninstall，收到 %q", action)
	}
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("无法定位自身路径: %w", err)
	}
	if err := autostartInstall(exePath, configPath); err != nil {
		return err
	}
	fmt.Println("已开启开机自启，配置文件:", configPath)
	return nil
}

// xmlEscape 转义写进 plist 的路径（用户名里可能有 & < >）。
func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
