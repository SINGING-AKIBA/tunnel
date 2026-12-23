package client

import (
	"net"
	"net/http"
)

// EnableElevation 只由 Windows 桌面入口在面板开始服务前调用。
// 回调固定重启本程序，浏览器不能传入路径、参数或凭据。
func (d *Dashboard) EnableElevation(restart func() error) {
	d.elevate = restart
	d.mux.HandleFunc("/api/wireguard/elevate", d.auth(d.handleElevation))
}

func (d *Dashboard) canElevate() bool { return d.elevate != nil }

func (d *Dashboard) handleElevation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() || http.NewCrossOriginProtection().Check(r) != nil ||
		r.Header.Get("Origin") != "http://"+r.Host || !d.canElevate() {
		http.Error(w, "请从本机客户端操作", http.StatusForbidden)
		return
	}
	if !d.elevateMu.TryLock() {
		http.Error(w, "正在等待管理员授权", http.StatusConflict)
		return
	}
	if err := d.elevate(); err != nil {
		d.elevateMu.Unlock()
		http.Error(w, "未完成管理员授权，原客户端仍在运行。", http.StatusConflict)
		return
	}
	// UAC 获批后才退出。复用正常退出路径，避免重新启动时留下旧会话。
	d.handleQuit(w, r)
}
