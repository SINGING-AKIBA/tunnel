//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

type NftRunner func(context.Context, []string, string) error

func ExecNftRunner(ctx context.Context, args []string, input string) error {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(input)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft %v: %w: %s", args, err, strings.TrimSpace(string(output)))
	}
	return nil
}

type LinuxNATConfig struct {
	WANInterface       string
	WireGuardInterface string
	IPv4Network        string
	IPv6Network        string
	EnableIPv6         bool
}

type LinuxNATManager struct {
	runner NftRunner
	table  string
}

func NewLinuxNATManager() *LinuxNATManager {
	return &LinuxNATManager{runner: ExecNftRunner, table: "tunnel"}
}

func NewLinuxNATManagerWithRunner(runner NftRunner) (*LinuxNATManager, error) {
	if runner == nil {
		return nil, errors.New("nft runner is required")
	}
	return &LinuxNATManager{runner: runner, table: "tunnel"}, nil
}

func (m *LinuxNATManager) Apply(ctx context.Context, cfg LinuxNATConfig) (NetworkSnapshot, error) {
	if err := validateInterfaceName(cfg.WANInterface); err != nil {
		return nil, fmt.Errorf("validate WAN interface: %w", err)
	}
	if err := validateInterfaceName(cfg.WireGuardInterface); err != nil {
		return nil, fmt.Errorf("validate WireGuard interface: %w", err)
	}
	ipv4, err := canonicalCIDR(cfg.IPv4Network)
	if err != nil {
		return nil, fmt.Errorf("validate IPv4 network: %w", err)
	}
	ipv6 := ""
	if cfg.EnableIPv6 {
		ipv6, err = canonicalCIDR(cfg.IPv6Network)
		if err != nil {
			return nil, fmt.Errorf("validate IPv6 network: %w", err)
		}
	}
	_ = m.runner(ctx, []string{"delete", "table", "inet", m.table}, "")
	script := buildNftScript(m.table, cfg.WANInterface, cfg.WireGuardInterface, ipv4, ipv6)
	if err := m.runner(ctx, []string{"-f", "-"}, script); err != nil {
		return nil, fmt.Errorf("install WireGuard NAT rules: %w", err)
	}
	return &nftSnapshot{runner: m.runner, table: m.table}, nil
}

type nftSnapshot struct {
	runner NftRunner
	table  string
}

func (s *nftSnapshot) Restore(ctx context.Context) error {
	return s.runner(ctx, []string{"delete", "table", "inet", s.table}, "")
}

func buildNftScript(table, wan, wg, ipv4, ipv6 string) string {
	var b strings.Builder
	b.WriteString("add table inet ")
	b.WriteString(table)
	b.WriteByte('\n')
	b.WriteString("add chain inet ")
	b.WriteString(table)
	b.WriteString(" forward { type filter hook forward priority filter; policy accept; }\n")
	b.WriteString("add rule inet ")
	b.WriteString(table)
	b.WriteString(" forward iifname ")
	b.WriteString(strconv.Quote(wg))
	b.WriteString(" oifname ")
	b.WriteString(strconv.Quote(wan))
	b.WriteString(" accept\n")
	b.WriteString("add rule inet ")
	b.WriteString(table)
	b.WriteString(" forward iifname ")
	b.WriteString(strconv.Quote(wan))
	b.WriteString(" oifname ")
	b.WriteString(strconv.Quote(wg))
	b.WriteString(" ct state established,related accept\n")
	b.WriteString("add chain inet ")
	b.WriteString(table)
	b.WriteString(" postrouting { type nat hook postrouting priority srcnat; policy accept; }\n")
	b.WriteString("add rule inet ")
	b.WriteString(table)
	b.WriteString(" postrouting oifname ")
	b.WriteString(strconv.Quote(wan))
	b.WriteString(" ip saddr ")
	b.WriteString(ipv4)
	b.WriteString(" masquerade\n")
	if ipv6 != "" {
		b.WriteString("add rule inet ")
		b.WriteString(table)
		b.WriteString(" postrouting oifname ")
		b.WriteString(strconv.Quote(wan))
		b.WriteString(" ip6 saddr ")
		b.WriteString(ipv6)
		b.WriteString(" masquerade\n")
	}
	return b.String()
}

func canonicalCIDR(value string) (string, error) {
	_, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil {
		return "", err
	}
	return network.String(), nil
}
