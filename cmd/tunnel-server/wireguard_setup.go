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

// setupExistingWireGuardConfig upgrades an existing server configuration without
// rotating its global token, dashboard credentials, TLS identity, or registry state.
func setupExistingWireGuardConfig(path, host string, cfg config.ServerConfig) (config.ServerConfig, error) {
	if runtime.GOOS != "linux" {
		return config.ServerConfig{}, errors.New("WireGuard 服务端初始化需要 Linux")
	}
	host = strings.TrimSpace(host)
	if net.ParseIP(host) == nil && !validWireGuardHostname(host) {
		return config.ServerConfig{}, errors.New("请填写客户端可访问的域名或 IP，不含协议和端口")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return config.ServerConfig{}, errors.New("请先安装 nftables，WireGuard 出口 NAT 需要 nft")
	}

	wanInterface := strings.TrimSpace(cfg.WireGuardWANInterface)
	if wanInterface == "" {
		routes, err := exec.Command("ip", "-j", "-4", "route", "get", "1.1.1.1").Output()
		if err != nil {
			return config.ServerConfig{}, fmt.Errorf("识别 IPv4 出口网卡失败，请确认已安装 iproute2 且有默认路由: %w", err)
		}
		var result []struct {
			Device string `json:"dev"`
		}
		if err := json.Unmarshal(routes, &result); err != nil {
			return config.ServerConfig{}, fmt.Errorf("解析 IPv4 路由失败: %w", err)
		}
		if len(result) != 1 || result[0].Device == "" || result[0].Device == "lo" {
			return config.ServerConfig{}, errors.New("未找到可用的 IPv4 出口网卡")
		}
		wanInterface = result[0].Device
	}

	updated, err := buildExistingWireGuardConfig(path, host, wanInterface, cfg)
	if err != nil {
		return config.ServerConfig{}, err
	}
	if err := ensureSetupKey(updated.WireGuardPrivateKeyPath); err != nil {
		return config.ServerConfig{}, fmt.Errorf("准备 WireGuard 服务端私钥失败: %w", err)
	}
	return updated, nil
}

const defaultWireGuardClientPool = "10.240.1.0/24"

// 旧版未启用 WireGuard 时也会写入覆盖网关的默认池。只替换未使用的
// 出厂占位配置，已启用或已有注册状态的配置由运行时分配器保留网关。
func unusedWireGuardDefaults(path string, cfg config.ServerConfig) bool {
	defaults := config.DefaultServerConfig()
	if cfg.WireGuardInterface != "" || cfg.WireGuardPrivateKeyPath != "" || cfg.WireGuardEndpoint != "" ||
		cfg.WireGuardEnableIPv6 || cfg.WireGuardIPv4Pool != defaults.WireGuardIPv4Pool ||
		cfg.WireGuardIPv4Address != defaults.WireGuardIPv4Address || cfg.WireGuardIPv6Pool != defaults.WireGuardIPv6Pool ||
		cfg.WireGuardIPv6Address != defaults.WireGuardIPv6Address {
		return false
	}
	statePath := cfg.WireGuardStatePath
	if strings.TrimSpace(statePath) == "" {
		statePath = path + ".wireguard-state.json"
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		return false
	}
	if !filepath.IsAbs(statePath) {
		_, err := os.Stat(filepath.Join(filepath.Dir(path), statePath))
		return os.IsNotExist(err)
	}
	return true
}

// buildExistingWireGuardConfig preserves existing credentials, TLS paths and state-file locations.
func buildExistingWireGuardConfig(path, host, wanInterface string, cfg config.ServerConfig) (config.ServerConfig, error) {
	host = strings.TrimSpace(host)
	wanInterface = strings.TrimSpace(wanInterface)
	if net.ParseIP(host) == nil && !validWireGuardHostname(host) {
		return config.ServerConfig{}, errors.New("请填写客户端可访问的域名或 IP，不含协议和端口")
	}
	if wanInterface == "" || wanInterface == "lo" {
		return config.ServerConfig{}, errors.New("WireGuard WAN 出口网卡无效")
	}
	if cfg.WireGuardListenPort == 0 {
		cfg.WireGuardListenPort = 51820
	}
	if cfg.WireGuardListenPort < 1 || cfg.WireGuardListenPort > 65535 {
		return config.ServerConfig{}, fmt.Errorf("WireGuard UDP 端口必须在 1-65535 之间，当前为 %d", cfg.WireGuardListenPort)
	}
	if unusedWireGuardDefaults(path, cfg) {
		cfg.WireGuardIPv4Pool = defaultWireGuardClientPool
		cfg.WireGuardIPv6Pool = ""
		cfg.WireGuardIPv6Address = ""
	}
	if strings.TrimSpace(cfg.WireGuardInterface) == "" {
		cfg.WireGuardInterface = "wg-tunnel-srv"
	}
	if strings.TrimSpace(cfg.WireGuardPrivateKeyPath) == "" {
		cfg.WireGuardPrivateKeyPath = path + ".wireguard.key"
	}
	if strings.TrimSpace(cfg.WireGuardStatePath) == "" {
		cfg.WireGuardStatePath = path + ".wireguard-state.json"
	}
	if strings.TrimSpace(cfg.WireGuardIPv4Pool) == "" {
		cfg.WireGuardIPv4Pool = defaultWireGuardClientPool
	}
	if strings.TrimSpace(cfg.WireGuardIPv4Address) == "" {
		cfg.WireGuardIPv4Address = "10.240.0.1/16"
	}
	cfg.WireGuardEndpoint = net.JoinHostPort(host, strconv.Itoa(cfg.WireGuardListenPort))
	cfg.WireGuardWANInterface = wanInterface
	cfg.WireGuardEnableForwarding = true
	cfg.WireGuardEnableNAT = true
	return cfg, nil
}

// ensureSetupKey creates a server private key only when the configured path is
// absent. Existing keys are validated and never overwritten.
func ensureSetupKey(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("WireGuard 服务端私钥路径不能为空")
	}
	if _, err := os.Lstat(path); err == nil {
		return checkSetupKey(path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return checkSetupKey(path)
	}
	if err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := fmt.Fprintln(file, key.String()); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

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
	cfg.WireGuardIPv4Pool = defaultWireGuardClientPool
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
