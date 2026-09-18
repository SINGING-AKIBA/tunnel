// Command webexport 把客户端面板打包成单个可独立运行的 HTML 文件。
//
// 该文件把 Aurora 设计系统样式、前端运行时与应用逻辑全部内联进一个 HTML，
// 产物零外部依赖，可直接双击打开预览，也可复制进任意项目复用。
//
// 用法：
//
//	go run ./tools/webexport                    # 输出到 webexport/tunnel-console.html
//	go run ./tools/webexport -out dist/x.html   # 指定输出路径
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 需要内联的资源相对项目根目录的路径。
var assets = []struct {
	placeholder string
	path        string
	kind        string // css / js
}{
	{"/*__AURORA_CSS__*/", "internal/server/web/aurora.css", "css"},
	{"/*__AURORA_JS__*/", "internal/server/web/aurora.js", "js"},
	{"/*__APP_JS__*/", "webexport/app.js", "js"},
}

const templatePath = "webexport/template.html"

func main() {
	out := flag.String("out", "webexport/tunnel-console.html", "输出的单文件 HTML 路径")
	root := flag.String("root", "", "项目根目录，默认自动探测")
	flag.Parse()

	projectRoot, err := findRoot(*root)
	if err != nil {
		fail("定位项目根目录失败: %v", err)
	}

	tplPath := filepath.Join(projectRoot, templatePath)
	tpl, err := os.ReadFile(tplPath)
	if err != nil {
		fail("读取模板失败: %v", err)
	}
	html := string(tpl)

	var total int
	for _, a := range assets {
		p := filepath.Join(projectRoot, a.path)
		data, err := os.ReadFile(p)
		if err != nil {
			fail("读取资源 %s 失败: %v", a.path, err)
		}
		content := string(data)

		// JS 内联进 <script> 时，必须避免出现字面量 "</script>"，否则会提前闭合标签
		if a.kind == "js" {
			content = strings.ReplaceAll(content, "</script>", `<\/script>`)
		}

		if !strings.Contains(html, a.placeholder) {
			fail("模板中缺少占位符 %s", a.placeholder)
		}
		html = strings.Replace(html, a.placeholder, content, 1)
		total += len(content)
		fmt.Printf("  已内联 %-22s %8d 字节\n", filepath.Base(a.path), len(content))
	}

	// 校验没有遗留占位符
	for _, a := range assets {
		if strings.Contains(html, a.placeholder) {
			fail("占位符 %s 未被替换", a.placeholder)
		}
	}

	outPath := *out
	if !filepath.IsAbs(outPath) {
		outPath = filepath.Join(projectRoot, outPath)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		fail("创建输出目录失败: %v", err)
	}
	if err := os.WriteFile(outPath, []byte(html), 0o644); err != nil {
		fail("写入输出文件失败: %v", err)
	}

	size := len(html)
	fmt.Printf("\n已生成单文件面板: %s\n", outPath)
	fmt.Printf("  总大小 %s（内联资源 %s）\n", humanSize(size), humanSize(total))
	fmt.Println("  该文件零外部依赖，双击即可打开预览（默认演示模式）")
}

// findRoot 定位包含 go.mod 的项目根目录。
func findRoot(hint string) (string, error) {
	if hint != "" {
		abs, err := filepath.Abs(hint)
		if err != nil {
			return "", err
		}
		return abs, nil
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
	return "", fmt.Errorf("未找到 go.mod，请用 -root 指定项目根目录（当前 %s）", wd)
}

func humanSize(n int) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := unit, 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "错误: "+format+"\n", args...)
	os.Exit(1)
}
