package server

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/log"
)

type wireGuardCheck struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Message string `json:"message"`
}

type wireGuardDiagnostics struct {
	CheckedAt time.Time        `json:"checkedAt"`
	Checks    []wireGuardCheck `json:"checks"`
}

type wireGuardDiagnosticsCache struct {
	mu     sync.Mutex
	report wireGuardDiagnostics
	policy config.WireGuardEgressPolicy
}

type wireGuardDiagnosticProbe struct {
	platform string
	readFile func(string) ([]byte, error)
	run      func(context.Context, string, ...string) ([]byte, error)
}

func (s *Server) wireGuardDiagnostics() wireGuardDiagnostics {
	cache := &s.wireguardDiagnosticsCache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cfg := s.store.Get()
	if cache.policy == cfg.WireGuardEgress && time.Since(cache.report.CheckedAt) < 15*time.Second {
		return cache.report
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cache.policy = cfg.WireGuardEgress
	cache.report = inspectWireGuardHost(ctx, cfg, wireGuardDiagnosticProbe{
		platform: runtime.GOOS, readFile: os.ReadFile,
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			step, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			if name == "iptables" {
				return readIPTables(step, args...)
			}
			return exec.CommandContext(step, name, args...).Output()
		},
	})
	return cache.report
}

func (s *Server) logWireGuardDiagnostics() {
	for _, check := range s.wireGuardDiagnostics().Checks {
		if check.State == "warning" {
			log.Warnf("WireGuard 网络诊断 [%s]：%s", check.ID, check.Message)
		}
	}
}

func inspectWireGuardHost(ctx context.Context, cfg config.ServerConfig, probe wireGuardDiagnosticProbe) wireGuardDiagnostics {
	report := wireGuardDiagnostics{CheckedAt: time.Now().UTC(), Checks: []wireGuardCheck{}}
	add := func(id, state, message string) {
		report.Checks = append(report.Checks, wireGuardCheck{id, state, message})
	}
	if !wireGuardConfigured(cfg) {
		add("configuration", "skipped", "未启用 WireGuard。")
		return report
	}
	if probe.platform != "linux" {
		add("platform", "skipped", "此检查适用于 Linux 服务端。")
		return report
	}
	wg := strings.TrimSpace(cfg.WireGuardInterface)
	wan := strings.TrimSpace(cfg.WireGuardWANInterface)
	for _, iface := range []struct{ id, name, label string }{
		{"wireguard_interface", wg, "WireGuard 网卡"},
		{"wan_interface", wan, "公网出口网卡"},
	} {
		switch {
		case iface.name == "":
			add(iface.id, "warning", iface.label+"未配置。")
		default:
			out, err := probe.run(ctx, "ip", "-j", "link", "show", "dev", iface.name)
			var links []struct {
				IfName string   `json:"ifname"`
				Flags  []string `json:"flags"`
			}
			if err != nil || json.Unmarshal(out, &links) != nil || len(links) != 1 || links[0].IfName != iface.name {
				add(iface.id, "unknown", iface.label+"无法核实；请检查网卡名称及 ip 命令是否可用。")
			} else if !hasDiagnosticToken(links[0].Flags, "UP") {
				add(iface.id, "warning", iface.label+"存在，但未启用。")
			} else {
				add(iface.id, "ok", iface.label+"已启用。")
			}
		}
	}
	if cfg.WireGuardListenPort > 0 && cfg.WireGuardListenPort <= 65535 {
		output, err := probe.run(ctx, "ss", "-H", "-lun", "sport = :"+strconv.Itoa(cfg.WireGuardListenPort))
		switch {
		case err != nil:
			add("udp_listener", "unknown", "无法读取 UDP 监听；请检查 ss 工具。")
		case strings.TrimSpace(string(output)) == "":
			add("udp_listener", "warning", "未发现配置的 WireGuard UDP 端口在监听。")
		default:
			add("udp_listener", "ok", "观察到配置的 UDP 端口在监听；公网安全组和客户端握手仍需实测。")
		}
	} else {
		add("udp_listener", "unknown", "未配置有效的固定 UDP 端口，无法按配置核实监听。")
	}
	checkForwarding := func(id, path, family string) {
		out, err := probe.readFile(path)
		switch {
		case err != nil:
			add(id, "unknown", "无法读取 "+family+" 转发开关。")
		case strings.TrimSpace(string(out)) != "1":
			add(id, "warning", family+" 转发未启用，来自隧道的流量无法正常转发。")
		default:
			add(id, "ok", family+" 转发已启用。")
		}
	}
	checkForwarding("ipv4_forwarding", "/proc/sys/net/ipv4/ip_forward", "IPv4")
	if cfg.WireGuardEnableIPv6 {
		checkForwarding("ipv6_forwarding", "/proc/sys/net/ipv6/conf/all/forwarding", "IPv6")
	}

	pool, poolErr := netip.ParsePrefix(strings.TrimSpace(cfg.WireGuardIPv4Pool))
	if poolErr != nil || !pool.Addr().Is4() || wg == "" || wan == "" {
		add("egress_route", "unknown", "缺少有效的 IPv4 地址池或网卡配置，无法检查转发路由。")
	} else {
		source := pool.Masked().Addr()
		if pool.Contains(source.Next()) {
			source = source.Next()
		}
		// Linux can reject a simulated forwarded packet whose source is the
		// WireGuard host's own address. Use a client address in the pool.
		if local, err := netip.ParsePrefix(cfg.WireGuardIPv4Address); err == nil && source == local.Addr() && pool.Contains(source.Next()) {
			source = source.Next()
		}
		out, err := probe.run(ctx, "ip", "-j", "-4", "route", "get", "1.1.1.1", "from", source.String(), "iif", wg)
		var routes []struct {
			Dev string `json:"dev"`
		}
		if err != nil || json.Unmarshal(out, &routes) != nil || len(routes) != 1 || routes[0].Dev == "" {
			add("egress_route", "unknown", "无法确认隧道 IPv4 出口路由，请检查策略路由和网关。")
		} else if routes[0].Dev != wan {
			add("egress_route", "warning", "隧道 IPv4 的路由出口与配置的 WAN 网卡不一致。")
		} else {
			add("egress_route", "ok", "隧道 IPv4 的路由出口与配置一致；这项检查不会向公网发包。")
		}
	}

	if cfg.WireGuardEnableNAT {
		out, err := probe.run(ctx, "nft", "list", "table", "inet", "tunnel_wg_nat")
		switch {
		case err != nil:
			add("tunnel_nat", "unknown", "无法读取 Tunnel NAT 规则表；请检查规则是否存在、nft 工具及权限。")
		case poolErr != nil || !pool.Addr().Is4() || wan == "":
			add("tunnel_nat", "unknown", "缺少有效的 IPv4 地址池或 WAN 网卡，无法核实 NAT。")
		case !hasTunnelMasquerade(string(out), wan, pool.Masked().String()):
			add("tunnel_nat", "warning", "未找到匹配 WireGuard IPv4 地址池和 WAN 网卡的 Tunnel NAT 规则。")
		default:
			add("tunnel_nat", "ok", "找到匹配 IPv4 地址池和 WAN 网卡的 NAT 规则；实际命中需由客户端流量确认。")
		}
	} else {
		add("tunnel_nat", "skipped", "Tunnel 未启用托管 NAT；若需公网出口，应由现有网络提供 NAT 或回程路由。")
	}

	nft, nftErr := probe.run(ctx, "nft", "-j", "list", "ruleset")
	if cfg.WireGuardEgress.FirewalldIn != "" || hasFirewalldForward(nft) {
		p := cfg.WireGuardEgress
		switch {
		case p.FirewalldIn == "":
			add("forward_firewall", "warning", "检测到 firewalld 转发链。即使 iptables 默认允许，仍可能被区域规则拒绝。请在「应用端口放行」预览整个 VPN 地址池的网页访问策略。")
		case !hasFirewalldForward(nft):
			add("forward_firewall", "unknown", "已保存 firewalld 策略，未核实当前转发链。请刷新「应用端口放行」检查运行状态。")
		default:
			_, name := fwNames(p)
			active, e := probe.run(ctx, "firewall-cmd", "--get-active-policies")
			if e != nil || !hasDiagnosticToken(strings.Fields(string(active)), name) {
				add("forward_firewall", "warning", "未检测到已启用的 firewalld 托管策略，请检查区域绑定并重新预览。")
			} else if !hasDiagnosticToken(strings.Split(p.TCP, ","), "443") || p.DNS == "" {
				add("forward_firewall", "warning", "firewalld 策略缺少 TCP 443 或 DNS，请检查「应用端口放行」。")
			} else {
				add("forward_firewall", "ok", "已检测到 firewalld 活动策略，配置地址池 "+p.Pool+"。实际访问仍需客户端验证。")
			}
		}
		add("client_end_to_end", "unknown", "请从客户端验证 VPN 握手、隧道 DNS 和网页访问。")
		return report
	}
	iptables, iptablesErr := probe.run(ctx, "iptables", "-S")
	if iptablesErr != nil {
		// 命令可能只读到部分规则，不能据此判断托管链完整。
		iptables = nil
		if cfg.WireGuardEnableNAT || cfg.WireGuardEgress.WireGuard != "" {
			add("egress_iptables", "warning", firewallToolError(ctx, "读取", "iptables", iptablesErr).Error())
		}
	}
	// 默认丢弃是风险信号，不等于已判定丢包；自定义链可能有精确的放行。
	if (nftErr == nil && hasForwardDropPolicy(nft)) ||
		(iptablesErr == nil && hasDiagnosticLine(string(iptables), "-P FORWARD DROP")) {
		state, message := forwardFirewallDiagnostic(cfg, string(iptables))
		add("forward_firewall", state, message)
	} else {
		add("forward_firewall", "unknown", "未能确认实际转发许可；自定义防火墙链和云安全组仍需结合客户端请求验证。")
	}
	add("client_end_to_end", "unknown", "服务端自检不代表公网代理可用。Windows MTU、DNS、握手和两种代理的真实 HTTPS 需从客户端实测。")
	return report
}

func forwardFirewallDiagnostic(cfg config.ServerConfig, rules string) (string, string) {
	if !hasDiagnosticLine(rules, "-P FORWARD DROP") {
		return "warning", "发现默认丢弃的转发链。请核对 nftables 和现有防火墙是否放行隧道到公网的流量及回程。"
	}
	p := cfg.WireGuardEgress
	if p.WireGuard == "" {
		if cfg.WireGuardEnableNAT {
			return "warning", "FORWARD 默认丢弃。若 VPN 已握手却打不开网页，请在「应用端口放行」核对预填的网页访问设置，点击「预览并放行」后确认。"
		}
		return "warning", "FORWARD 默认丢弃。请管理员核对现有转发规则、NAT 和回程路由。"
	}
	layout, err := inspectEgressLayout(rules, egressChain(p), false)
	current, invalid := makeEgressPolicy(cfg, p.TCP, p.UDP, p.DNS)
	current.Standalone = layout.plain
	if err != nil || !layout.managed || invalid != nil || current != p {
		return "warning", "FORWARD 默认丢弃，未确认当前出口的托管放行。请核对网卡、地址池和防火墙，再重新预览并放行。"
	}
	var missing []string
	if !hasDiagnosticToken(strings.Split(p.TCP, ","), "443") {
		missing = append(missing, "TCP 443")
	}
	if p.DNS == "" {
		missing = append(missing, "DNS")
	}
	if len(missing) > 0 {
		return "warning", "FORWARD 默认丢弃，托管策略缺少 " + strings.Join(missing, " 和 ") + "。若需网页访问，请在「应用端口放行」补齐并确认。"
	}
	return "unknown", "FORWARD 默认丢弃，已找到 Tunnel 转发链。请核对客户端 DNS 与放行地址一致，并在客户端检测 HTTPS。"
}

func hasDiagnosticToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}

func hasDiagnosticLine(output, want string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.Join(strings.Fields(line), " ") == want {
			return true
		}
	}
	return false
}

func hasTunnelMasquerade(output, wan, pool string) bool {
	for _, line := range strings.Split(output, "\n") {
		tokens := strings.Fields(line)
		if len(tokens) >= 6 && tokens[0] == "oifname" && strings.Trim(tokens[1], "\"") == wan &&
			strings.Join(tokens[2:5], " ") == "ip saddr "+pool && tokens[len(tokens)-1] == "masquerade" {
			return true
		}
	}
	return false
}

func hasFirewalldForward(output []byte) bool {
	var rules struct {
		Entries []struct {
			Chain *struct{ Table, Hook string } `json:"chain"`
		} `json:"nftables"`
	}
	if json.Unmarshal(output, &rules) != nil {
		return false
	}
	for _, e := range rules.Entries {
		if e.Chain != nil && e.Chain.Table == "firewalld" && e.Chain.Hook == "forward" {
			return true
		}
	}
	return false
}

func hasForwardDropPolicy(output []byte) bool {
	var rules struct {
		Entries []struct {
			Chain *struct {
				Hook   string `json:"hook"`
				Policy string `json:"policy"`
				Family string `json:"family"`
			} `json:"chain"`
		} `json:"nftables"`
	}
	if json.Unmarshal(output, &rules) != nil {
		return false
	}
	for _, entry := range rules.Entries {
		c := entry.Chain
		if c != nil && c.Hook == "forward" && c.Policy == "drop" && (c.Family == "ip" || c.Family == "inet") {
			return true
		}
	}
	return false
}
