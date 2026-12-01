package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"tunnel/internal/config"
)

func initializeWireGuardConfig(path, host string, cfg config.ServerConfig) error {
	if runtime.GOOS != "linux" {
		return errors.New("WireGuard 服务端初始化需要 Linux")
	}
	host = strings.TrimSpace(host)
	if net.ParseIP(host) == nil && !validWireGuardHostname(host) {
		return errors.New("请填写客户端可访问的域名或 IP，不含协议和端口")
	}
	routes, err := exec.Command("ip", "-j", "-4", "route", "get", "1.1.1.1").Output()
	if err != nil {
		return fmt.Errorf("识别 IPv4 出口网卡失败，请确认已安装 iproute2 且有默认路由: %w", err)
	}
	var result []struct {
		Device string `json:"dev"`
	}
	if err := json.Unmarshal(routes, &result); err != nil {
		return fmt.Errorf("解析 IPv4 路由失败: %w", err)
	}
	if len(result) != 1 || result[0].Device == "" || result[0].Device == "lo" {
		return errors.New("未找到可用的 IPv4 出口网卡")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("请先安装 nftables，WireGuard 出口 NAT 需要 nft")
	}

	cfg.WireGuardInterface = "wg-tunnel-srv"
	cfg.WireGuardPrivateKeyPath = path + ".wireguard.key"
	cfg.WireGuardStatePath = path + ".wireguard-state.json"
	cfg.WireGuardEndpoint = net.JoinHostPort(host, strconv.Itoa(cfg.WireGuardListenPort))
	cfg.WireGuardIPv4Pool = "10.240.1.0/24"
	cfg.WireGuardIPv6Address = ""
	cfg.WireGuardIPv6Pool = ""
	cfg.WireGuardWANInterface = result[0].Device
	cfg.WireGuardEnableForwarding = true
	cfg.WireGuardEnableNAT = true

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(path), ".tunnel-setup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	newConfig := filepath.Join(stage, "server.json")
	if err := config.SaveConfig(newConfig, cfg); err != nil {
		return err
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	newKey := filepath.Join(stage, "server.key")
	if err := os.WriteFile(newKey, []byte(key.String()+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Link(newKey, cfg.WireGuardPrivateKeyPath); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("保存 WireGuard 私钥失败: %w", err)
		}
		if err := checkSetupKey(cfg.WireGuardPrivateKeyPath); err != nil {
			return err
		}
	}
	// 使用硬链接一次性发布配置，目标已存在时拒绝覆盖。
	return os.Link(newConfig, path)
}

var wireguardDNSLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validWireGuardHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !wireguardDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// 初始化中断时可以复用先前已经写入的私钥。
func checkSetupKey(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("WireGuard 私钥必须是权限为 0600 的普通文件: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if _, err := wgtypes.ParseKey(strings.TrimSpace(string(data))); err != nil {
		return fmt.Errorf("已有 WireGuard 私钥无效: %w", err)
	}
	return nil
}
