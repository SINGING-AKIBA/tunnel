package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/wireguard"
)

// Never call Store.Load on the user's file here. Loading a malformed file
// through the regular recovery path can move it to .bad.
func desktopRelay() (config.ClientConfig, error) {
	b, err := os.ReadFile(filepath.Join(client.ConfigDir(), "client.json"))
	var fields struct {
		ServerAddr, Token, WireGuardServerFingerprint string
		ServerPort                                    int
	}
	if err != nil || json.Unmarshal(b, &fields) != nil {
		return config.ClientConfig{}, errors.New("无法读取桌面客户端的中转配置")
	}
	return config.ClientConfig{ServerAddr: fields.ServerAddr, ServerPort: fields.ServerPort, Token: fields.Token, WireGuardServerFingerprint: fields.WireGuardServerFingerprint}, nil
}

// Use the same login and one-use invitation as the Linux dashboard. Refuse
// redirects and environment proxies. Never print any response body.
func panelAction(ctx context.Context, port int, password, action string, payload any, status int, reply any) error {
	jar, _ := cookiejar.New(nil)
	c := http.Client{Jar: jar, Transport: &http.Transport{}, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer c.CloseIdleConnections()
	post := func(path string, input any, want int, result any) error {
		body, err := json.Marshal(input)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+local(port)+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := c.Do(req)
		if err != nil {
			return errors.New("无法连接测试面板")
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			return fmt.Errorf("测试面板 %s 返回 HTTP %d", path, res.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(res.Body, 32768)).Decode(result)
	}
	if err := post("/api/login", map[string]string{"user": "admin", "pwd": password}, http.StatusOK, &struct{}{}); err != nil {
		return err
	}
	return post(action, payload, status, reply)
}

func quitDesktop(home string, cfg config.ClientConfig) {
	if _, err := os.Stat(filepath.Join(home, "dashboard-access.txt")); err != nil {
		return
	}
	ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	if panelAction(ctx, cfg.DashboardPort, cfg.DashboardPwd, "/api/quit", struct{}{}, http.StatusOK, &struct{}{}) == nil {
		time.Sleep(time.Second)
	}
}

func (s session) invitation(ctx context.Context) (string, error) {
	var reply struct{ Code string }
	if err := panelAction(ctx, s.Panel, s.Password, "/api/wireguard/enrollments", map[string]any{"deviceName": "Windows VPN lab", "ttlSeconds": 1200}, http.StatusCreated, &reply); err != nil {
		return "", err
	}
	if _, pin, err := wireguard.ParseEnrollmentCode(reply.Code); err != nil || pin == "" {
		return "", errors.New("未获得绑定证书的设备邀请码")
	}
	return reply.Code, nil
}

func (s session) prepareDesktop(ctx context.Context, dir string) (config.ClientConfig, error) {
	cfg := config.DefaultClientConfig()
	path := filepath.Join(dir, "client.json")
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return cfg, errors.New("拒绝覆盖已有客户端配置")
	}
	ports, err := tcpPorts(3)
	if err != nil {
		return cfg, err
	}
	code, err := s.invitation(ctx)
	if err != nil {
		return cfg, err
	}
	cfg.ServerAddr, cfg.ServerPort = loopback, s.Control
	cfg.WireGuardEnrollmentToken = code
	cfg.WireGuardMode = "app-proxy"
	cfg.WireGuardDNSServers = []string{"10.251.0.1"}
	cfg.WireGuardInterface = "Lab" + rand.Text()[:8]
	cfg.WireGuardPrivateKeyPath = filepath.Join(dir, "vpn.key")
	cfg.DashboardPort, cfg.DashboardPwd = ports[0], rand.Text()
	cfg.WireGuardProxySOCKS5Addr = local(ports[1])
	cfg.WireGuardProxyHTTPAddr = local(ports[2])
	return cfg, config.SaveConfig(path, cfg)
}
