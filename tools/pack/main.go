// Command pack 打包发布产物：
// Windows 免安装客户端 exe + macOS .app + Linux 客户端/服务端二进制。
//
// 全部由纯 Go 交叉编译产出，不需要 Mac、不需要 cgo、不需要 Docker
// （桌面外壳不使用 cgo，原因见 cmd/tunnel-client/desktop.go 顶部注释）。
//
// 用法：
//
//	go run ./tools/pack                      # 输出到 dist/，客户端与服务端都出
//	go run ./tools/pack -target server       # 只出 Linux 服务端
//	go run ./tools/pack -arch arm64          # 只出 macOS Apple Silicon 客户端
//	go run ./tools/pack -out build -version 1.1.0
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"tunnel/internal/util"
)

// WireGuard 数据面在 Windows 上由 wintun 包用
// LOAD_LIBRARY_SEARCH_APPLICATION_DIR 加载 wintun.dll，必须与 exe 同目录。
//
//go:embed wintun.dll
var wintunDLL []byte

const (
	clientApp = "TunnelClient"
	bundleID  = "com.tunnel.client"
	clientBin = "tunnel-client"
	clientCmd = "./cmd/tunnel-client"

	serverBin = "tunnel-server"
	serverCmd = "./cmd/tunnel-server"
)

func main() {
	out := flag.String("out", "dist", "产物输出目录")
	target := flag.String("target", "all", "打包目标：all / client / server")
	arch := flag.String("arch", "both", "macOS 架构：arm64 / amd64 / both")
	windowsOnly := flag.Bool("windows-only", false, "只打包 Windows 客户端（要求 -target client）")
	version := flag.String("version", "1.0.0", "写入 Info.plist 的版本号")
	root := flag.String("root", "", "项目根目录，默认自动探测")
	flag.Parse()
	if *windowsOnly && *target != "client" {
		fail("-windows-only 要求 -target client")
	}

	projectRoot, err := findRoot(*root)
	if err != nil {
		fail("定位项目根目录失败: %v", err)
	}
	outDir := *out
	if !filepath.IsAbs(outDir) {
		outDir = filepath.Join(projectRoot, outDir)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fail("创建输出目录失败: %v", err)
	}

	switch *target {
	case "all", "client", "server":
	default:
		fail("-target 只支持 all / client / server")
	}

	if *target == "all" || *target == "client" {
		packClient(projectRoot, outDir, *arch, *version, *windowsOnly)
	}
	if *target == "all" || *target == "server" {
		packServer(projectRoot, outDir)
	}

	fmt.Printf("\n产物目录: %s\n", outDir)
}

// packClient 打包客户端桌面产物。
func packClient(projectRoot, outDir, arch, version string, windowsOnly bool) {
	// 桌面产物必须默认进桌面模式：-H=windowsgui 没有控制台窗口，
	// 双击若走非桌面分支就只是静默跑在后台，用户看起来像「点了没反应」。
	const desktopDefault = "-X main.defaultDesktop=true"

	fmt.Println("客户端：")
	// -H=windowsgui 隐藏控制台窗口，像个桌面程序；日志同时写文件，见 setupDesktopLog
	exePath := filepath.Join(outDir, clientApp+"-windows-amd64.exe")
	if err := build(projectRoot, clientCmd, "windows", "amd64", "-s -w -H=windowsgui "+desktopDefault, exePath); err != nil {
		fail("构建 Windows 客户端失败: %v", err)
	}
	report(exePath)

	// WireGuard 客户端创建 Wintun 虚拟网卡需要同目录的 wintun.dll，
	// 缺失时报 "Error loading wintun.dll DLL: The specified module could not be found."
	dllPath := filepath.Join(outDir, "wintun.dll")
	if err := os.WriteFile(dllPath, wintunDLL, 0o644); err != nil {
		fail("写入 wintun.dll 失败: %v", err)
	}
	report(dllPath)
	if windowsOnly {
		return
	}

	arches := []string{"arm64", "amd64"}
	switch arch {
	case "arm64", "amd64":
		arches = []string{arch}
	case "both":
	default:
		fail("-arch 只支持 arm64 / amd64 / both")
	}
	for _, a := range arches {
		appDir := filepath.Join(outDir, fmt.Sprintf("%s-macos-%s.app", clientApp, a))
		if err := buildAppBundle(projectRoot, appDir, a, version, desktopDefault); err != nil {
			fail("构建 macOS %s 客户端失败: %v", a, err)
		}
		report(filepath.Join(appDir, "Contents", "MacOS", clientBin))
	}

	// Linux 客户端不注入 defaultDesktop：多数是跑在无头机器上，
	// 默认拉浏览器没意义。需要桌面模式运行时自己加 -desktop。
	for _, a := range []string{"amd64", "arm64"} {
		out := filepath.Join(outDir, fmt.Sprintf("%s-linux-%s", clientBin, a))
		if err := build(projectRoot, clientCmd, "linux", a, "-s -w", out); err != nil {
			fail("构建 linux/%s 客户端失败: %v", a, err)
		}
		report(out)
	}

	fmt.Println("  应用代理使用用户态 WireGuard，无需管理员权限或虚拟网卡")
	fmt.Println("  Windows  双击 exe 启动。全局 IPv4 需要管理员权限和同目录的 wintun.dll")
	fmt.Println("  macOS    双击 .app 启动应用代理，未签名的应用可能被 Gatekeeper 拦截")
	fmt.Println("           从 Windows 传输请用 zip/tar，Compress-Archive 会丢掉可执行权限")
	fmt.Println("  Linux    赋予可执行权限后运行，桌面模式加 -desktop。全局 IPv4 需要 root 权限")
}

// packServer 打包服务端产物。
//
// 只出 Linux：服务端是部署在服务器上的，CGO_ENABLED=0 产出静态链接单文件，
// 不依赖 glibc 版本，Alpine 等 musl 发行版也能直接跑。
func packServer(projectRoot, outDir string) {
	fmt.Println("服务端：")
	for _, a := range []string{"amd64", "arm64"} {
		out := filepath.Join(outDir, fmt.Sprintf("%s-linux-%s", serverBin, a))
		if err := build(projectRoot, serverCmd, "linux", a, "-s -w", out); err != nil {
			fail("构建 linux/%s 服务端失败: %v", a, err)
		}
		report(out)
	}

	fmt.Println("  部署  上传对应架构的程序并命名为 tunnel-server，执行 chmod +x ./tunnel-server")
	fmt.Println("        systemd 安装用 sudo ./tunnel-server install，启动用 sudo systemctl start tunnel-server")
	fmt.Println("        sudo 安装使用原用户，直接用 root 安装使用 root。切换账号前请停服并备份。")
	fmt.Println("        默认面板仅监听 127.0.0.1，首次启动的凭据保存在 /opt/tunnel/server.json。")
	fmt.Println("        自定义服务单元的账号、网络权限及升级步骤见 deploy/README.md")
}

// buildAppBundle 组装 macOS .app 目录结构。
func buildAppBundle(projectRoot, appDir, arch, version, ldflags string) error {
	macOSDir := filepath.Join(appDir, "Contents", "MacOS")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		return err
	}
	if err := build(projectRoot, clientCmd, "darwin", arch, "-s -w "+ldflags, filepath.Join(macOSDir, clientBin)); err != nil {
		return err
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>` + clientApp + `</string>
  <key>CFBundleDisplayName</key><string>Tunnel 客户端</string>
  <key>CFBundleIdentifier</key><string>` + bundleID + `</string>
  <key>CFBundleExecutable</key><string>` + clientBin + `</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>` + version + `</string>
  <key>CFBundleShortVersionString</key><string>` + version + `</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
`
	return os.WriteFile(filepath.Join(appDir, "Contents", "Info.plist"), []byte(plist), 0o644)
}

// build 交叉编译单个平台的产物。
func build(projectRoot, pkg, goos, goarch, ldflags, out string) error {
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", out, pkg)
	cmd.Dir = projectRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// report 打印产物路径与大小。
func report(path string) {
	fi, err := os.Stat(path)
	if err != nil {
		fmt.Printf("  %-44s 生成失败\n", filepath.Base(path))
		return
	}
	fmt.Printf("  %-44s %10s\n", filepath.Base(path), util.FormatBytes(uint64(fi.Size())))
}

// findRoot 定位包含 go.mod 的项目根目录。
func findRoot(hint string) (string, error) {
	if hint != "" {
		return filepath.Abs(hint)
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := wd
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("未找到 go.mod，请用 -root 指定（当前 %s）", wd)
}

func fail(format string, args ...any) {
	fmt.Fprintln(os.Stderr, "错误: "+strings.TrimSpace(fmt.Sprintf(format, args...)))
	os.Exit(1)
}
