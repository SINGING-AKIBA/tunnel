package wireguard

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// 系统网卡和内存网卡使用同一套 WireGuard 对端配置。IPC 含私钥，不得写入日志。
func nativePeerConfig(ctx context.Context, cfg ClientConfig) (string, []netip.Prefix, error) {
	privateKey, err := wgtypes.ParseKey(strings.TrimSpace(cfg.PrivateKey))
	if err != nil {
		return "", nil, fmt.Errorf("parse client private key: %w", err)
	}
	serverKey, err := wgtypes.ParseKey(strings.TrimSpace(cfg.ServerKey))
	if err != nil {
		return "", nil, fmt.Errorf("parse server public key: %w", err)
	}
	endpoint, err := ResolveNativeEndpoint(ctx, cfg.Endpoint)
	if err != nil {
		return "", nil, err
	}
	allowed, err := nativeAllowedPrefixes(cfg.AllowedIPs)
	if err != nil {
		return "", nil, err
	}

	config := strings.Builder{}
	config.WriteString("private_key=")
	config.WriteString(hex.EncodeToString(privateKey[:]))
	config.WriteByte('\n')
	if cfg.ListenPort > 0 {
		config.WriteString("listen_port=")
		config.WriteString(strconv.Itoa(cfg.ListenPort))
		config.WriteByte('\n')
	}
	config.WriteString("replace_peers=true\n")
	config.WriteString("public_key=")
	config.WriteString(hex.EncodeToString(serverKey[:]))
	config.WriteByte('\n')
	config.WriteString("endpoint=")
	config.WriteString(endpoint)
	config.WriteByte('\n')
	config.WriteString("replace_allowed_ips=true\n")
	for _, prefix := range allowed {
		config.WriteString("allowed_ip=")
		config.WriteString(prefix.String())
		config.WriteByte('\n')
	}
	if cfg.Keepalive > 0 {
		seconds := int(cfg.Keepalive / time.Second)
		if seconds < 1 {
			seconds = 1
		}
		config.WriteString("persistent_keepalive_interval=")
		config.WriteString(strconv.Itoa(seconds))
		config.WriteByte('\n')
	}
	config.WriteByte('\n')
	return config.String(), allowed, nil
}

// 无论启动是否成功都由引擎接管网卡生命周期。
func startWireGuardEngine(tunnel tun.Device, ipc string) (*device.Device, error) {
	engine := device.NewDevice(tunnel, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "tunnel-wireguard: "))
	if err := engine.Up(); err != nil {
		engine.Close()
		return nil, fmt.Errorf("start native WireGuard device: %w", err)
	}
	if err := engine.IpcSet(ipc); err != nil {
		engine.Close()
		return nil, fmt.Errorf("configure native WireGuard device: %w", err)
	}
	return engine, nil
}

func nativeAllowedPrefixes(values []string) ([]netip.Prefix, error) {
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("parse native client allowed ip %q: %w", value, err)
		}
		result = append(result, prefix)
	}
	if len(result) == 0 {
		return nil, errors.New("at least one native client allowed ip is required")
	}
	return result, nil
}
