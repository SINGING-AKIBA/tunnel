package client

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"

	"tunnel/internal/config"
)

// 只允许本机用户为同一台已绑定的服务器轮换证书。未消费的邀请仍绑定原指纹。
func (d *Dashboard) handleRotateControlPin(w http.ResponseWriter, r *http.Request) {
	fail := func(code int, msg string) { writeJSON(w, code, map[string]string{"error": msg}) }
	if r.Method != http.MethodPost {
		fail(http.StatusMethodNotAllowed, "仅支持 POST")
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() || http.NewCrossOriginProtection().Check(r) != nil ||
		r.Header.Get("Origin") != "http://"+r.Host {
		fail(http.StatusForbidden, "请从本机客户端操作")
		return
	}
	var req struct {
		ServerAddr string
		ServerPort int
		DeviceID   string
		OldPin     string
		NewPin     string
		Confirmed  bool
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil || !req.Confirmed {
		fail(http.StatusBadRequest, "请先从可信管理面板核对新指纹并确认更新")
		return
	}
	pin := strings.ToLower(strings.TrimSpace(req.NewPin))
	if _, err := hex.DecodeString(pin); err != nil || len(pin) != 64 || strings.EqualFold(pin, req.OldPin) {
		fail(http.StatusBadRequest, "请提供新的 64 位 SHA-256 指纹")
		return
	}
	before := d.client.Config()
	if before.WireGuardEnrollmentToken != "" || (before.WireGuardDeviceToken == "" && (before.Token == "" || req.OldPin == "")) ||
		before.ServerAddr != req.ServerAddr || before.ServerPort != req.ServerPort ||
		before.WireGuardDeviceID != req.DeviceID || before.WireGuardServerFingerprint != req.OldPin {
		fail(http.StatusConflict, "服务器或设备身份已变化，请刷新配置。未完成注册请使用新邀请码。")
		return
	}
	// 只进行 TLS 握手，不登录、不发送凭据，也不采信对端自行提供的新指纹。
	probe := before
	probe.WireGuardServerFingerprint = pin
	conn, err := dialControl(r.Context(), probe)
	if err != nil {
		if errors.Is(err, ErrControlTLSIdentityMismatch) {
			fail(http.StatusBadRequest, "新指纹与当前服务器证书不匹配，已保留原指纹。请核对控制端口和服务端面板。")
		} else {
			fail(http.StatusBadGateway, "无法完成控制连接 TLS 验证，已保留原指纹。请检查地址、端口和网络。")
		}
		return
	}
	_ = conn.Close()
	changed := errors.New("验证期间连接设置已变化，请刷新后重试")
	err = d.client.store.UpdateIf(func(cfg *config.ClientConfig) error {
		if !sameControlDial(before, *cfg) {
			return changed
		}
		cfg.WireGuardServerFingerprint = pin
		return nil
	})
	if errors.Is(err, changed) {
		fail(http.StatusConflict, changed.Error())
		return
	}
	if err != nil {
		fail(http.StatusInternalServerError, "指纹保存失败，请检查客户端配置目录写入权限")
		return
	}
	d.client.NotifyReload()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "reconnecting": true})
}
