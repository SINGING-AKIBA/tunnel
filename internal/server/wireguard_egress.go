package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/log"
)

const egressRuleTag = "tunnel-wg-egress-v1"

type egressState struct {
	mu          sync.Mutex
	lastApplied config.WireGuardEgressPolicy
}
type egressRequest struct {
	Action       string  `json:"action"`
	TCP          string  `json:"tcp"`
	UDP          string  `json:"udp"`
	DNS          *string `json:"dns,omitempty"`
	Confirmation string  `json:"confirmation"`
}
type egressPlan struct {
	Policy       config.WireGuardEgressPolicy `json:"policy"`
	Confirmation string                       `json:"confirmation"`
	Action       string                       `json:"action"`
	Parent       string                       `json:"parent"`
	Backend      string                       `json:"backend"`
}
type firewallLayout struct {
	managed  bool
	plain    bool
	position int
}

func (l firewallLayout) parent() string {
	if l.plain {
		return "FORWARD"
	}
	return "DOCKER-USER"
}

var excludedEgressIPv4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4",
}

func normalizeEgressPorts(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 16 {
		return "", errors.New("每种协议最多选择 16 个端口。")
	}
	seen := make(map[int]bool)
	var ports []int
	for _, part := range parts {
		part = strings.TrimSpace(part)
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 || part != strconv.Itoa(port) {
			return "", errors.New("请输入 1 到 65535 的单个端口，以英文逗号分隔，不支持通配符或范围。")
		}
		if port == 53 {
			return "", errors.New("DNS 端口 53 应只对指定解析器配置，不由应用端口放行。")
		}
		if !seen[port] {
			ports = append(ports, port)
			seen[port] = true
		}
	}
	sort.Ints(ports)
	items := make([]string, len(ports))
	for i, p := range ports {
		items[i] = strconv.Itoa(p)
	}
	return strings.Join(items, ","), nil
}

// DNS 还应排除专用服务及过渡协议网段，不影响已有应用端口策略。
var excludedEgressDNSIPv4 = append(slices.Clone(excludedEgressIPv4),
	"192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.175.48.0/24",
)

func normalizeEgressDNS(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 4 {
		return "", errors.New("最多指定 4 个公网 IPv4 DNS 地址。")
	}
	ips := make([]netip.Addr, 0, len(parts))
	for _, item := range parts {
		ip, err := netip.ParseAddr(strings.TrimSpace(item))
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
			return "", errors.New("DNS 只能填写公网 IPv4 地址，多个地址用英文逗号分隔。")
		}
		for _, block := range excludedEgressDNSIPv4 {
			if netip.MustParsePrefix(block).Contains(ip) {
				return "", errors.New("DNS 不能使用私网、保留或特殊用途地址。")
			}
		}
		ips = append(ips, ip)
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return strings.Join(parts[:len(ips)], ","), nil
}

func makeEgressPolicy(cfg config.ServerConfig, tcp, udp, dns string) (config.WireGuardEgressPolicy, error) {
	var p config.WireGuardEgressPolicy
	var err error
	if p.TCP, err = normalizeEgressPorts(tcp); err != nil {
		return p, err
	}
	if p.UDP, err = normalizeEgressPorts(udp); err != nil {
		return p, err
	}
	if p.TCP == "" && p.UDP == "" {
		return p, errors.New("至少选择一个应用端口；清空请用撤销。")
	}
	if p.DNS, err = normalizeEgressDNS(dns); err != nil {
		return p, err
	}
	p.WireGuard, p.WAN = cfg.WireGuardInterface, cfg.WireGuardWANInterface
	prefix, err := netip.ParsePrefix(cfg.WireGuardIPv4Pool)
	if !cfg.WireGuardEnableNAT || !validEgressInterface(p.WireGuard) || !validEgressInterface(p.WAN) ||
		p.WireGuard == p.WAN || p.WAN == "lo" || err != nil || !prefix.Addr().Is4() {
		return p, errors.New("需先启用服务端 IPv4 WireGuard NAT，并配置不同的 WireGuard 和公网网卡。")
	}
	prefix = prefix.Masked()
	for _, private := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		parent := netip.MustParsePrefix(private)
		if prefix.Bits() >= parent.Bits() && parent.Contains(prefix.Addr()) {
			p.Pool = prefix.String()
			return p, nil
		}
	}
	return p, errors.New("自动放行只支持 RFC1918 私有 IPv4 地址池。")
}

func validEgressInterface(name string) bool {
	if len(name) == 0 || len(name) > 15 || name[0] == '-' {
		return false
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("_.-", c)) {
			return false
		}
	}
	return true
}

func egressChain(p config.WireGuardEgressPolicy) string {
	digest := sha256.Sum256([]byte(p.WireGuard + "\x00" + p.WAN + "\x00" + p.Pool))
	return "TLSWG-" + hex.EncodeToString(digest[:6])
}

func inspectEgressLayout(output string, chain string, removing bool) (firewallLayout, error) {
	layout := firewallLayout{position: 1}
	var forwardDrop, dockerChain, dockerJump, chainExists bool
	var forwardRules, ownedReferences, returns int
	var dockerRules []string
	for _, line := range strings.Split(output, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n := strings.Join(f, " ")
		switch n {
		case "-P FORWARD DROP":
			forwardDrop = true
		case "-N DOCKER-USER":
			dockerChain = true
		case "-A FORWARD -j DOCKER-USER":
			dockerJump = true
		case "-N " + chain:
			chainExists = true
		}
		if f[0] != "-A" {
			continue
		}
		if f[1] == "FORWARD" {
			forwardRules++
		}
		if f[1] == "DOCKER-USER" {
			dockerRules = append(dockerRules, n)
		}
		if f[1] == chain && !containsEgressTag(f) {
			return layout, errors.New("发现同名链中有非 Tunnel 规则，未修改防火墙。")
		}
		for i := 2; i+1 < len(f); i++ {
			if (f[i] == "-j" || f[i] == "-g") && f[i+1] == chain {
				// Only accept the exact unconditional jump created by Tunnel.
				// iptables -S may quote the comment.
				if (f[1] != "DOCKER-USER" && f[1] != "FORWARD") || len(f) != 8 || i != 6 ||
					f[2] != "-m" || f[3] != "comment" || !containsEgressTag(f) || f[i] != "-j" {
					return layout, errors.New("发现未知防火墙规则引用 Tunnel 链，未修改防火墙。")
				}
				layout.plain = f[1] == "FORWARD"
				ownedReferences++
			}
		}
	}
	if ownedReferences > 1 || chainExists != (ownedReferences == 1) {
		return layout, errors.New("Tunnel 链的归属不能确认，未修改防火墙。")
	}
	layout.managed = chainExists
	if removing {
		return layout, nil
	}
	if !forwardDrop {
		return layout, errors.New("未检测到 iptables FORWARD 默认 DROP，无需在此处放行。请检查现有转发规则、NAT 和上游网络。")
	}
	// A standalone host needs no Docker hook. Never insert an ACCEPT ahead
	// of another administrator's FORWARD rules or an incomplete Docker setup.
	if !dockerChain && !dockerJump && len(dockerRules) == 0 && forwardRules == ownedReferences &&
		(!layout.managed || layout.plain) {
		layout.plain = true
		return layout, nil
	}
	if !dockerChain || !dockerJump || layout.plain {
		return layout, errors.New("现有 FORWARD 规则无法安全托管。仅支持默认 DROP 的空转发链或标准 DOCKER-USER 链，请由管理员核对现有规则。")
	}
	for i, line := range dockerRules {
		switch line {
		case "-A DOCKER-USER -j RETURN":
			if i != len(dockerRules)-1 {
				return layout, errors.New("DOCKER-USER 存在提前返回规则，不自动放行。")
			}
			returns++
		case "-A DOCKER-USER -j DROP", "-A DOCKER-USER -j REJECT", "-A DOCKER-USER -j ACCEPT":
			return layout, errors.New("DOCKER-USER 有全局终止规则，不能安全插入。")
		}
	}
	layout.position = len(dockerRules) + 1 - returns
	return layout, nil
}

func containsEgressTag(fields []string) bool {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "--comment" && strings.Trim(fields[i+1], "\"") == egressRuleTag {
			return true
		}
	}
	return false
}

func egressRestoreScript(p config.WireGuardEgressPolicy, layout firewallLayout, removing bool) string {
	chain := egressChain(p)
	if removing && !layout.managed {
		return ""
	}
	marker := " -m comment --comment " + egressRuleTag
	var b strings.Builder
	fmt.Fprintln(&b, "*filter")
	switch {
	case removing:
		fmt.Fprintf(&b, "-D %s%s -j %s\n-F %s\n-X %s\n", layout.parent(), marker, chain, chain, chain)
	case !layout.managed && layout.plain:
		fmt.Fprintf(&b, "-N %s\n-A FORWARD%s -j %s\n", chain, marker, chain)
	case !layout.managed:
		fmt.Fprintf(&b, "-N %s\n-I DOCKER-USER %d%s -j %s\n", chain, layout.position, marker, chain)
	default:
		fmt.Fprintf(&b, "-F %s\n", chain)
	}
	if !removing {
		// 私网和云元数据不得经此托管规则放行；RETURN 保留已有防火墙规则。
		for _, block := range excludedEgressIPv4 {
			fmt.Fprintf(&b, "-A %s -i %s -d %s%s -j RETURN\n", chain, p.WireGuard, block, marker)
			fmt.Fprintf(&b, "-A %s -o %s -s %s%s -j RETURN\n", chain, p.WireGuard, block, marker)
		}
		for _, entry := range []struct{ proto, ports string }{{"tcp", p.TCP}, {"udp", p.UDP}} {
			if entry.ports == "" {
				continue
			}
			for _, port := range strings.Split(entry.ports, ",") {
				fmt.Fprintf(&b, "-A %s -i %s -o %s -s %s -p %s --dport %s -m conntrack --ctstate NEW,ESTABLISHED%s -j ACCEPT\n",
					chain, p.WireGuard, p.WAN, p.Pool, entry.proto, port, marker)
				fmt.Fprintf(&b, "-A %s -i %s -o %s -d %s -p %s --sport %s -m conntrack --ctstate ESTABLISHED%s -j ACCEPT\n",
					chain, p.WAN, p.WireGuard, p.Pool, entry.proto, port, marker)
			}
		}
		if p.DNS != "" {
			for _, dns := range strings.Split(p.DNS, ",") {
				for _, proto := range []string{"udp", "tcp"} {
					fmt.Fprintf(&b, "-A %s -i %s -o %s -s %s -d %s/32 -p %s --dport 53 -m conntrack --ctstate NEW,ESTABLISHED%s -j ACCEPT\n",
						chain, p.WireGuard, p.WAN, p.Pool, dns, proto, marker)
					fmt.Fprintf(&b, "-A %s -i %s -o %s -s %s/32 -d %s -p %s --sport 53 -m conntrack --ctstate ESTABLISHED%s -j ACCEPT\n",
						chain, p.WAN, p.WireGuard, dns, p.Pool, proto, marker)
				}
			}
		}
	}
	fmt.Fprintln(&b, "COMMIT")
	return b.String()
}

func checkEgressNetwork(p config.WireGuardEgressPolicy, removing bool) error {
	if runtime.GOOS != "linux" {
		return errors.New("仅 Linux 支持应用端口放行。")
	}
	if !removing {
		for _, name := range []string{p.WireGuard, p.WAN} {
			nic, err := net.InterfaceByName(name)
			if err != nil || nic.Flags&net.FlagUp == 0 {
				return errors.New("WireGuard 或 WAN 网卡未就绪，请先检查服务端网络。")
			}
		}
		f, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
		if err != nil || strings.TrimSpace(string(f)) != "1" {
			return errors.New("IPv4 转发未启用或无法读取。")
		}
	}
	return nil
}

func readEgressFirewall(ctx context.Context, p config.WireGuardEgressPolicy, removing bool) (string, firewallLayout, error) {
	var invalid firewallLayout
	if err := checkEgressNetwork(p, removing); err != nil {
		return "", invalid, err
	}
	raw, err := readIPTables(ctx, "-w", "2", "-S")
	if err != nil {
		return "", invalid, firewallToolError(ctx, "读取", "iptables", err)
	}
	layout, err := inspectEgressLayout(string(raw), egressChain(p), removing)
	return string(raw), layout, err
}

func readIPTables(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "iptables", args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, err
}

// 规则中可能有地址、注释和其他业务信息。只返回识别出的错误类别，不回传命令输出。
func firewallToolError(ctx context.Context, action, tool string, err error) error {
	prefix := action + " " + tool + " 失败。"
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil, errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return errors.New(prefix + "操作超时或已取消，请稍后重新预览。")
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, os.ErrNotExist):
		return errors.New(prefix + "请检查工具是否已安装，以及服务的 PATH 是否包含工具目录。")
	case errors.Is(err, os.ErrPermission):
		return errors.New(prefix + "服务账号没有执行该工具的权限。")
	case errors.As(err, &exit):
		detail := strings.ToLower(string(exit.Stderr))
		switch {
		case strings.Contains(detail, "can't open socket to ipset"):
			return errors.New(prefix + "无法打开 ipset 原始套接字。请检查服务的 AmbientCapabilities 和 CapabilityBoundingSet 是否均包含 CAP_NET_ADMIN 和 CAP_NET_RAW，更新后重启服务。")
		case strings.Contains(detail, "kernel module xt_set is not loaded"):
			return errors.New(prefix + "请检查服务端内核的 xt_set 和 ipset 支持。")
		case strings.Contains(detail, "xtables lock"), strings.Contains(detail, "xtables.lock"):
			return errors.New(prefix + "请检查 xtables 锁是否被占用或服务账号无权访问。")
		case strings.Contains(detail, "permission denied"), strings.Contains(detail, "operation not permitted"), strings.Contains(detail, "must be root"):
			return errors.New(prefix + "请检查服务进程的 CAP_NET_ADMIN 和系统安全策略。")
		}
	}
	return errors.New(prefix + "请检查工具版本、运行权限和防火墙规则状态。")
}

func applyEgressScript(ctx context.Context, script string) error {
	if script == "" {
		return nil
	}
	for _, test := range []bool{true, false} {
		args := []string{"--wait", "2", "--noflush"}
		action := "应用"
		if test {
			args = append(args, "--test")
			action = "校验"
		}
		cmd := exec.CommandContext(ctx, "iptables-restore", args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.Stdin = strings.NewReader(script)
		if _, err := cmd.Output(); err != nil {
			return firewallToolError(ctx, action, "iptables-restore", err)
		}
	}
	return nil
}

func savedEgressPolicy(cfg config.ServerConfig) (config.WireGuardEgressPolicy, error) {
	p := cfg.WireGuardEgress
	if p == (config.WireGuardEgressPolicy{}) {
		return p, nil
	}
	// 撤销时使用已经保存的范围，不使用可能已修改的网卡设置。
	savedCfg := config.ServerConfig{WireGuardInterface: p.WireGuard, WireGuardWANInterface: p.WAN, WireGuardIPv4Pool: p.Pool, WireGuardEnableNAT: true}
	valid, err := makeEgressPolicy(savedCfg, p.TCP, p.UDP, p.DNS)
	valid.Standalone = p.Standalone
	if p.FirewalldIn != "" && validFirewalldBinding(p) {
		valid.FirewalldIn, valid.FirewalldOut = p.FirewalldIn, p.FirewalldOut
		valid.FirewalldOwnZone, valid.FirewalldDigest = p.FirewalldOwnZone, p.FirewalldDigest
	}
	if err != nil || valid != p {
		return p, errors.New("保存的放行策略无效，未修改防火墙。")
	}
	return p, nil
}
func sameEgressScope(a, b config.WireGuardEgressPolicy) bool {
	return a.WireGuard == b.WireGuard && a.WAN == b.WAN && a.Pool == b.Pool
}

type egressFirewall struct {
	native *firewalldBackend
	read   func(context.Context, config.WireGuardEgressPolicy, bool) (string, firewallLayout, error)
	apply  func(context.Context, string) error
}

func (s *Server) handleWireGuardEgress(w http.ResponseWriter, r *http.Request) {
	s.serveWireGuardEgress(w, r, egressFirewall{read: readEgressFirewall, apply: applyEgressScript, native: systemFirewalld()})
}

func (s *Server) serveWireGuardEgress(w http.ResponseWriter, r *http.Request, firewall egressFirewall) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, err error) { writeJSON(w, code, map[string]any{"error": err.Error()}) }
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		fail(http.StatusMethodNotAllowed, errors.New("仅支持 GET 和 POST。"))
		return
	}
	var request egressRequest
	if r.Method == http.MethodPost {
		content, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		// 自定义标头阻止第三方网页用表单代替管理员确认；跨域预检不放行。
		if content != "application/json" || r.Header.Get("X-Tunnel-Firewall-Action") != "1" {
			fail(http.StatusForbidden, errors.New("需要从已登录的管理面板提交此操作。"))
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&request); err != nil {
			fail(http.StatusBadRequest, errors.New("请求格式无效。"))
			return
		}
		if err := dec.Decode(new(any)); err != io.EOF {
			fail(http.StatusBadRequest, errors.New("请求只能包含一个对象。"))
			return
		}
	}
	s.egress.mu.Lock()
	defer s.egress.mu.Unlock()
	cfg := s.store.Get()
	if r.Method == http.MethodGet {
		backend, detail, applied := "iptables", "", s.egress.lastApplied == cfg.WireGuardEgress && cfg.WireGuardEgress.WireGuard != ""
		if firewall.native != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			backend, detail, applied = firewall.native.status(ctx, cfg, applied)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"policy":      cfg.WireGuardEgress,
			"lastApplied": applied,
			"backend":     backend, "detail": detail, "pool": cfg.WireGuardIPv4Pool,
			"linux":      runtime.GOOS == "linux",
			"defaultDNS": config.DefaultClientConfig().WireGuardDNSServers,
		})
		return
	}
	select {
	case <-s.closeCh:
		fail(http.StatusServiceUnavailable, errors.New("服务正在关闭。"))
		return
	default:
	}

	previous, err := savedEgressPolicy(cfg)
	if err != nil {
		fail(http.StatusConflict, err)
		return
	}
	p := previous
	removing := request.Action == "preview-revoke" || request.Action == "revoke"
	switch request.Action {
	case "preview", "apply":
		// 旧版面板不提交 DNS，只有显式传入空字符串才清空已确认的解析器。
		dns := previous.DNS
		if request.DNS != nil {
			dns = *request.DNS
		}
		p, err = makeEgressPolicy(cfg, request.TCP, request.UDP, dns)
		if err == nil && previous.WireGuard != "" && !sameEgressScope(previous, p) {
			err = errors.New("现有策略的网络范围已变，先撤销旧策略。")
		}
	case "preview-revoke", "revoke":
		if previous.WireGuard == "" {
			err = errors.New("没有已保存的放行策略。")
		}
	default:
		err = errors.New("未知操作。")
	}
	if err != nil {
		fail(http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	if fw := firewall.native; fw != nil && !(removing && previous.FirewalldIn == "") {
		active, detectErr := fw.active(ctx)
		if detectErr != nil {
			fail(http.StatusConflict, detectErr)
			return
		}
		if active || previous.FirewalldIn != "" {
			if !active || (previous.WireGuard != "" && previous.FirewalldIn == "") {
				fail(http.StatusConflict, errors.New("防火墙已切换，请先在原后端撤销旧策略再重新预览。"))
				return
			}
			if err := fw.check(p, removing); err != nil {
				fail(http.StatusConflict, err)
				return
			}
			s.serveFirewalld(ctx, w, fw, request, previous, p, removing)
			return
		}
	}
	raw, layout, err := firewall.read(ctx, p, removing)
	if err != nil {
		fail(http.StatusConflict, err)
		return
	}
	if !removing {
		p.Standalone = layout.plain
	} else if !layout.managed {
		// The host may already have removed the jump. Preview the scope of
		// the saved authorization that is about to be cleared.
		layout.plain = p.Standalone
	}
	script := egressRestoreScript(p, layout, removing)
	digest := sha256.Sum256(bytes.Join([][]byte{[]byte(raw), []byte(script), []byte(fmt.Sprintf("%v", previous))}, []byte{0}))
	confirmation := hex.EncodeToString(digest[:])
	action := "apply"
	if removing {
		action = "revoke"
	}
	if strings.HasPrefix(request.Action, "preview") {
		writeJSON(w, http.StatusOK, egressPlan{Policy: p, Confirmation: confirmation, Action: action, Parent: layout.parent(), Backend: "iptables"})
		return
	}
	if request.Confirmation != confirmation {
		fail(http.StatusConflict, errors.New("规则已变化或未预览，请重新预览后确认。"))
		return
	}
	if err = firewall.apply(ctx, script); err != nil {
		fail(http.StatusConflict, err)
		return
	}
	next := p
	if removing {
		next = config.WireGuardEgressPolicy{}
	}
	if err = s.store.Update(func(cfg *config.ServerConfig) { cfg.WireGuardEgress = next }); err != nil {
		rollbackCtx, release := context.WithTimeout(context.Background(), 8*time.Second)
		defer release()
		restore := previous
		removeNew := previous.WireGuard == ""
		if removeNew {
			restore = p
		}
		_, l, readErr := firewall.read(rollbackCtx, restore, removeNew)
		if readErr == nil && !removeNew && l.plain != restore.Standalone {
			readErr = errors.New("之前确认的转发链已变化，无法自动恢复。")
		}
		if readErr == nil {
			readErr = firewall.apply(rollbackCtx, egressRestoreScript(restore, l, removeNew))
		}
		if readErr != nil {
			s.egress.lastApplied = config.WireGuardEgressPolicy{}
			log.Errorf("保存 WireGuard 放行配置失败，且无法确认自动恢复。")
			fail(http.StatusInternalServerError, errors.New("无法保存配置，且规则恢复未核实；请管理员检查。"))
			return
		}
		fail(http.StatusInternalServerError, errors.New("无法保存配置，已恢复之前规则。"))
		return
	}
	s.egress.lastApplied = next
	log.Infof("WireGuard 应用端口策略：%s，TCP %s，UDP %s，DNS %s", action, p.TCP, p.UDP, p.DNS)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": next})
}

func (s *Server) reconcileWireGuardEgress(removing bool) {
	s.egress.mu.Lock()
	defer s.egress.mu.Unlock()
	cfg := s.store.Get()
	if cfg.WireGuardEgress.WireGuard == "" {
		return
	}
	p, err := savedEgressPolicy(cfg)
	if err == nil && p.FirewalldIn != "" {
		// 原生策略由 firewalld 持久加载，服务启停时不重载全机防火墙。
		if !removing {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			fw := systemFirewalld()
			if fw == nil {
				log.Warnf("仅 Linux 支持 firewalld 放行。")
				return
			}
			_, detail, applied := fw.status(ctx, cfg, false)
			if applied {
				s.egress.lastApplied = p
			} else {
				log.Warnf("firewalld 放行未核实：%s", detail)
			}
		}
		return
	}
	if err == nil && !removing {
		current, validation := makeEgressPolicy(cfg, p.TCP, p.UDP, p.DNS)
		current.Standalone = p.Standalone
		if validation != nil || current != p {
			err = errors.New("网卡或地址池已修改，需重新确认放行范围。")
		}
	}
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_, layout, readErr := readEgressFirewall(ctx, p, removing)
		err = readErr
		if err == nil && !removing && layout.plain != p.Standalone {
			err = errors.New("转发链与管理员确认时不同，需在面板重新预览并确认。")
		}
		if err == nil {
			err = applyEgressScript(ctx, egressRestoreScript(p, layout, removing))
		}
	}
	if err != nil {
		log.Warnf("WireGuard 应用端口策略未恢复或撤销：%v", err)
		return
	}
	if !removing {
		s.egress.lastApplied = p
	}
}
