package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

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
