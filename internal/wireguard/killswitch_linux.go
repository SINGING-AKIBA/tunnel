//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

type LinuxKillSwitchConfig struct {
	InterfaceName string
	Endpoint      string
	lan           []netip.Prefix
}

type LinuxKillSwitchManager struct {
	runner NftRunner
	table  string
}

func NewLinuxKillSwitchManager() *LinuxKillSwitchManager {
	return &LinuxKillSwitchManager{runner: ExecNftRunner, table: "tunnel_killswitch"}
}

func NewLinuxKillSwitchManagerWithRunner(runner NftRunner) (*LinuxKillSwitchManager, error) {
	if runner == nil {
		return nil, errors.New("nft runner is required")
	}
	return &LinuxKillSwitchManager{runner: runner, table: "tunnel_killswitch"}, nil
}

func (m *LinuxKillSwitchManager) Apply(ctx context.Context, cfg LinuxKillSwitchConfig) (NetworkSnapshot, error) {
	if err := validateInterfaceName(cfg.InterfaceName); err != nil {
		return nil, fmt.Errorf("validate Kill Switch interface: %w", err)
	}
	endpoint, err := netip.ParseAddrPort(strings.TrimSpace(cfg.Endpoint))
	if err != nil || !endpoint.IsValid() || endpoint.Port() == 0 {
		return nil, fmt.Errorf("invalid WireGuard endpoint %q", cfg.Endpoint)
	}
	_ = m.runner(ctx, []string{"delete", "table", "inet", m.table}, "")
	script := buildKillSwitchScript(m.table, cfg.InterfaceName, endpoint, cfg.lan...)
	if err := m.runner(ctx, []string{"-f", "-"}, script); err != nil {
		return nil, fmt.Errorf("install Kill Switch rules: %w", err)
	}
	return &killSwitchSnapshot{runner: m.runner, table: m.table}, nil
}

type killSwitchSnapshot struct {
	runner NftRunner
	table  string
}

func (s *killSwitchSnapshot) Restore(ctx context.Context) error {
	return s.runner(ctx, []string{"delete", "table", "inet", s.table}, "")
}

func buildKillSwitchScript(table, interfaceName string, endpoint netip.AddrPort, lan ...netip.Prefix) string {
	var b strings.Builder
	b.WriteString("add table inet ")
	b.WriteString(table)
	b.WriteByte('\n')
	b.WriteString("add chain inet ")
	b.WriteString(table)
	b.WriteString(" output { type filter hook output priority filter; policy accept; }\n")
	b.WriteString("add chain inet ")
	b.WriteString(table)
	b.WriteString(" guard\n")
	b.WriteString("add rule inet ")
	b.WriteString(table)
	b.WriteString(" output jump guard\n")
	b.WriteString("add rule inet ")
	b.WriteString(table)
	b.WriteString(" guard oifname ")
	b.WriteString(strconv.Quote(interfaceName))
	b.WriteString(" accept\n")
	b.WriteString("add rule inet ")
	b.WriteString(table)
	b.WriteString(" guard oifname \"lo\" accept\n")
	b.WriteString("add rule inet ")
	b.WriteString(table)
	b.WriteString(" guard ")
	if endpoint.Addr().Is4() {
		b.WriteString("ip daddr ")
	} else {
		b.WriteString("ip6 daddr ")
	}
	b.WriteString(endpoint.Addr().String())
	b.WriteString(" udp dport ")
	b.WriteString(strconv.Itoa(int(endpoint.Port())))
	b.WriteString(" accept\n")
	if len(lan) > 0 {
		// 在原有连接放行之前禁止经物理网卡发出 DNS，保留隧道和回环。
		fmt.Fprintf(&b, "add rule inet %s guard tcp dport 53 drop\n", table)
		fmt.Fprintf(&b, "add rule inet %s guard udp dport 53 drop\n", table)
		for _, prefix := range lan {
			fmt.Fprintf(&b, "add rule inet %s guard ip daddr %s accept\n", table, prefix)
		}
	}
	fmt.Fprintf(&b, "add rule inet %s guard ct state established,related accept\n", table)
	b.WriteString("add rule inet ")
	b.WriteString(table)
	b.WriteString(" guard counter drop\n")
	return b.String()
}
