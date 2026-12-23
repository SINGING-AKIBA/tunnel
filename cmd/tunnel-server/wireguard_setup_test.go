package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/config"
	"tunnel/internal/wireguard"
)

func TestUpgradeUnusedDefaultsDoesNotAllocateGateway(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.WireGuardStatePath = filepath.Join(t.TempDir(), "wireguard-state.json")
	updated, err := buildExistingWireGuardConfig("server.json", "vpn.example.com", "eth0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := wireguard.NewRegistry("", updated.WireGuardIPv4Pool, updated.WireGuardIPv6Pool)
	if err != nil {
		t.Fatal(err)
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	first, err := reg.CreateDevice("u", "first", key.PublicKey().String())
	if err != nil {
		t.Fatal(err)
	}
	if first.Address4 != "10.240.1.1" || first.Address6 != "" || updated.WireGuardIPv6Address != "" {
		t.Fatalf("first assignment should match fresh IPv4 setup: %s %s", first.Address4, first.Address6)
	}
	if err := os.WriteFile(cfg.WireGuardStatePath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	preserved, err := buildExistingWireGuardConfig("server.json", "vpn.example.com", "eth0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if preserved.WireGuardIPv4Pool != cfg.WireGuardIPv4Pool || preserved.WireGuardIPv6Pool != cfg.WireGuardIPv6Pool {
		t.Fatal("existing registry must keep its configured address pools")
	}
}

func TestBuildExistingWireGuardConfigPreservesServerIdentity(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "server.key")
	cfg := config.DefaultServerConfig()
	cfg.Token = "keep-global-token"
	cfg.DashboardPwd = "keep-dashboard-password"
	cfg.ControlTLSCertPath = "/etc/tunnel/control-cert.pem"
	cfg.ControlTLSKeyPath = "/etc/tunnel/control-key.pem"
	cfg.WireGuardStatePath = "/var/lib/tunnel/wireguard-state.json"
	cfg.WireGuardPrivateKeyPath = keyPath
	cfg.WireGuardInterface = "wg-custom"
	cfg.WireGuardListenPort = 51821
	cfg.WireGuardIPv4Pool = "10.251.0.0/24"

	updated, err := buildExistingWireGuardConfig("/etc/tunnel/server.json", "vpn.example.com", "eth1", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Token != cfg.Token || updated.DashboardPwd != cfg.DashboardPwd ||
		updated.ControlTLSCertPath != cfg.ControlTLSCertPath || updated.ControlTLSKeyPath != cfg.ControlTLSKeyPath {
		t.Fatalf("existing credentials/TLS identity were changed: %+v", updated)
	}
	if updated.WireGuardStatePath != cfg.WireGuardStatePath || updated.WireGuardPrivateKeyPath != keyPath {
		t.Fatalf("existing WireGuard state/key paths were changed: %+v", updated)
	}
	if updated.WireGuardInterface != "wg-custom" || updated.WireGuardListenPort != 51821 ||
		updated.WireGuardIPv4Pool != "10.251.0.0/24" {
		t.Fatalf("existing WireGuard settings were not preserved: %+v", updated)
	}
	if updated.WireGuardEndpoint != "vpn.example.com:51821" || updated.WireGuardWANInterface != "eth1" ||
		!updated.WireGuardEnableForwarding || !updated.WireGuardEnableNAT {
		t.Fatalf("WireGuard data plane settings were not enabled: %+v", updated)
	}
}

func TestBuildExistingWireGuardConfigAddsMissingDefaults(t *testing.T) {
	cfg := config.ServerConfig{}
	updated, err := buildExistingWireGuardConfig(filepath.Join(t.TempDir(), "server.json"), "198.51.100.10", "ens3", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if updated.WireGuardInterface != "wg-tunnel-srv" || updated.WireGuardListenPort != 51820 ||
		updated.WireGuardPrivateKeyPath == "" || updated.WireGuardStatePath == "" ||
		updated.WireGuardIPv4Pool == "" || updated.WireGuardIPv4Address == "" {
		t.Fatalf("missing WireGuard defaults were not populated: %+v", updated)
	}
	if updated.WireGuardEndpoint != "198.51.100.10:51820" || updated.WireGuardWANInterface != "ens3" {
		t.Fatalf("unexpected endpoint or WAN interface: %+v", updated)
	}
}

func TestEnsureSetupKeyCreates0600AndNeverOverwrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose POSIX 0600 permission bits")
	}
	path := filepath.Join(t.TempDir(), "server.key")
	if err := ensureSetupKey(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 600", info.Mode().Perm())
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureSetupKey(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("existing WireGuard private key was overwritten")
	}
	if err := checkSetupKey(path); err != nil {
		t.Fatalf("created key did not validate: %v", err)
	}
}

func TestBuildExistingWireGuardConfigRejectsInvalidHostAndPort(t *testing.T) {
	cfg := config.DefaultServerConfig()
	if _, err := buildExistingWireGuardConfig("server.json", "https://vpn.example.com", "eth0", cfg); err == nil {
		t.Fatal("host with a scheme should be rejected")
	}
	cfg.WireGuardListenPort = 70000
	if _, err := buildExistingWireGuardConfig("server.json", "vpn.example.com", "eth0", cfg); err == nil {
		t.Fatal("out-of-range WireGuard port should be rejected")
	}
}
