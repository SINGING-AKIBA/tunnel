package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDesktopLogWithoutConsole(t *testing.T) {
	if dir := os.Getenv("TUNNEL_TEST_DESKTOP_LOG_DIR"); dir != "" {
		// GUI 进程可能没有可写的标准输出。在子进程内模拟，并检查非正常退出。
		if err := os.Stdout.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := setupDesktopLog(dir); err != nil {
			t.Fatal(err)
		}
		panic("desktop crash fixture")
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDesktopLogWithoutConsole$")
	cmd.Env = append(os.Environ(), "TUNNEL_TEST_DESKTOP_LOG_DIR="+dir, "GOTRACEBACK=single")
	if err := cmd.Run(); err == nil {
		t.Fatal("expected the fixture to exit with a panic")
	}
	data, err := os.ReadFile(filepath.Join(dir, "client.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"日志文件", "panic: desktop crash fixture", "TestDesktopLogWithoutConsole"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("desktop log missing %q", want)
		}
	}
}

// 验收打包的桌面程序，特意不传 -desktop，防止 Windows 隐藏控制台后静默启动。
func TestPackagedDesktopClient(t *testing.T) {
	exe := os.Getenv("TUNNEL_TEST_DESKTOP_EXE")
	if exe == "" {
		t.Skip("设置 TUNNEL_TEST_DESKTOP_EXE 后验证桌面包")
	}
	exe, err := filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("TUNNEL_HOME", dir)
	t.Setenv("TUNNEL_NO_BROWSER", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	// 模拟默认面板端口已被其他应用占用。
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	port := other.Listener.Addr().(*net.TCPAddr).Port
	cmd := exec.CommandContext(ctx, exe, "-dashboard", strconv.Itoa(port))
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var waitErr error
	done := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	var url string
	for url == "" {
		select {
		case <-done:
			t.Fatalf("桌面程序在面板就绪前退出: %v", waitErr)
		case <-time.After(100 * time.Millisecond):
			url, _ = runningPanelURL(dir)
		}
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:") || url == other.URL || strings.Contains(url, "#") {
		t.Fatal("实际面板地址不正确")
	}
	data, err := os.ReadFile(filepath.Join(dir, "dashboard-access.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) < 4 || lines[1] != "URL: "+url || !strings.HasPrefix(lines[3], "Password: ") {
		t.Fatal("登录说明未记录新端口及本地密码")
	}
	jar, _ := cookiejar.New(nil)
	h := &http.Client{Jar: jar, Timeout: 3 * time.Second}
	request := func(method, path, payload string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, url+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := h.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%s 返回 %d: %v", path, res.StatusCode, err)
		}
		return string(b)
	}
	login, _ := json.Marshal(map[string]string{"user": strings.TrimPrefix(lines[2], "Username: "), "pwd": strings.TrimPrefix(lines[3], "Password: ")})
	request(http.MethodPost, "/api/login", string(login))
	page := request(http.MethodGet, "/", "")
	if !strings.Contains(page, "让应用走代理") || !strings.Contains(page, "分享本机服务") ||
		!strings.Contains(request(http.MethodGet, "/api/status", ""), `"needsSetup":true`) {
		t.Fatal("桌面包未显示双入口或未等待首次配置")
	}
	request(http.MethodPost, "/api/quit", "")
	<-done
	if waitErr != nil {
		t.Fatalf("桌面客户端未正常退出: %v", waitErr)
	}
}

// TestPanelAlive 校验「已有实例」与「端口被其它软件占用」能被区分开。
func TestPanelAlive(t *testing.T) {
	ours := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"app":"tunnel-client","version":"1.0.0"}`))
	}))
	defer ours.Close()

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"hello":"world"}`))
	}))
	defer other.Close()

	if !panelAlive(hostPort(t, ours.URL)) {
		t.Error("本程序的面板应被识别为已有实例")
	}
	if panelAlive(hostPort(t, other.URL)) {
		t.Error("其它软件占用的端口不应被误判为已有实例")
	}
	if panelAlive("127.0.0.1:1") {
		t.Error("无人监听的端口不应被判定为存活")
	}
}

// TestListenPanel 校验端口冲突时的三种走向：
// 已有实例 → existing；桌面模式 → 自动换端口；非桌面模式 → 报错。
func TestListenPanel(t *testing.T) {
	// 占住一个端口，并在上面假装是本程序的面板
	port := freePort(t)
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("占用端口失败: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"app":"tunnel-client"}`))
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	gotLn, existing, err := listenPanel(port, true)
	if !existing || gotLn != nil || err != nil {
		t.Fatalf("已有实例时应返回 existing，实际 ln=%v existing=%v err=%v", gotLn, existing, err)
	}

	// 换成一个「其它软件」占用的端口：桌面模式应自动往后找
	port2 := freePort(t)
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ln2, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port2))
	if err != nil {
		t.Fatalf("占用端口失败: %v", err)
	}
	_ = other.Listener.Close()
	other.Listener = ln2
	other.Start()
	defer other.Close()

	gotLn, existing, err = listenPanel(port2, true)
	if err != nil || existing || gotLn == nil {
		t.Fatalf("桌面模式应自动换端口，实际 ln=%v existing=%v err=%v", gotLn, existing, err)
	}
	defer gotLn.Close()
	if gotLn.Addr().(*net.TCPAddr).Port == port2 {
		t.Error("应当换到别的端口")
	}

	// 非桌面模式保持原行为：报错，由调用方记录日志
	gotLn, existing, err = listenPanel(port2, false)
	if err == nil || existing || gotLn != nil {
		t.Fatalf("非桌面模式应直接报错，实际 ln=%v existing=%v err=%v", gotLn, existing, err)
	}
}

// TestXMLEscape 校验写进 LaunchAgent plist 的路径转义。
func TestXMLEscape(t *testing.T) {
	got := xmlEscape("/Users/a&b/Tunnel <x>.app")
	want := "/Users/a&amp;b/Tunnel &lt;x&gt;.app"
	if got != want {
		t.Errorf("转义错误\n实际 %q\n期望 %q", got, want)
	}
}

// hostPort 从 httptest 的 URL 取出 host:port。
func hostPort(t *testing.T, url string) string {
	t.Helper()
	return strings.TrimPrefix(url, "http://")
}

// freePort 申请一个空闲端口。
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("申请空闲端口失败: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
