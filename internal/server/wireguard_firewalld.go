package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"tunnel/internal/config"
)

// 使用 firewalld 原生策略。不要向 firewalld 的 nft 表插入临时规则，
// 也不要把隧道标为 trusted 或打开整个 public 区域的转发。
type firewalldBackend struct {
	active func(context.Context) (bool, error)
	check  func(config.WireGuardEgressPolicy, bool) error
	run    func(context.Context, ...string) (string, error)
}

func systemFirewalld() *firewalldBackend {
	if runtime.GOOS != "linux" {
		return nil
	}
	return &firewalldBackend{active: firewalldActive, check: checkEgressNetwork, run: firewallCmd}
}

func firewalldActive(ctx context.Context) (bool, error) {
	cmd := exec.CommandContext(ctx, "firewall-cmd", "--state")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err == nil && strings.TrimSpace(string(out)) == "running" {
		return true, nil
	}
	// 缺少工具时仍检查内核，避免将正在管理转发的 firewalld 误认成 iptables。
	if exec.CommandContext(ctx, "nft", "list", "table", "inet", "firewalld").Run() == nil {
		return false, errors.New("检测到 firewalld 规则，但无法连接 firewall-cmd，请检查服务状态和权限。")
	}
	if errors.Is(err, exec.ErrNotFound) || strings.TrimSpace(string(out)) == "not running" {
		return false, nil
	}
	return false, errors.New("无法确认 firewalld 运行状态，未切换到其他防火墙。")
}

func firewallCmd(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "firewall-cmd", args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	if ctx.Err() != nil {
		return "", errors.New("firewalld 操作超时，请刷新并核对状态。")
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		detail := strings.ToLower(string(exit.Stderr))
		if strings.Contains(detail, "authoriz") || strings.Contains(detail, "permission") || strings.Contains(detail, "polkit") {
			return "", errors.New("服务账号缺少 firewalld 管理授权。请使用已授权的服务账号，CAP_NET_ADMIN 不能替代 D-Bus 授权。")
		}
		if strings.Contains(detail, "unrecognized arguments") {
			return "", errors.New("需要支持策略对象的 firewalld 0.9.0 或更高版本。")
		}
	}
	// 不把主机规则、路径或工具原始输出返回给浏览器。
	op, _, _ := strings.Cut(args[len(args)-1], "=")
	return "", fmt.Errorf("firewalld 操作 %s 失败，请检查权限、策略对象和防火墙版本。", op)
}

func fwNames(p config.WireGuardEgressPolicy) (string, string) {
	key := strings.TrimPrefix(egressChain(p), "TLSWG-")[:10]
	return "tw" + key, "tp" + key
}
func validFWZone(s string) bool {
	return validEgressInterface(s) && s != "ANY" && s != "HOST"
}
func validFirewalldBinding(p config.WireGuardEgressPolicy) bool {
	z, _ := fwNames(p)
	digest, err := hex.DecodeString(p.FirewalldDigest)
	return err == nil && len(digest) == sha256.Size && !p.Standalone && validFWZone(p.FirewalldIn) && validFWZone(p.FirewalldOut) &&
		p.FirewalldIn != p.FirewalldOut && (!p.FirewalldOwnZone || p.FirewalldIn == z)
}

func fwHash(v any) string {
	data, _ := json.Marshal(v)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// LC_ALL=C 下的 --list-all-zones/--list-all-policies。去掉 active 标记和
// 无关排序，保留规则全文用于比对；不解析来自浏览器的区域、规则或对象名。
type fwObjects map[string][]string

func parseFWObjects(output string) (fwObjects, error) {
	objects := fwObjects{}
	name := ""
	for _, line := range strings.Split(output, "\n") {
		v := strings.TrimSpace(line)
		if v == "" {
			continue
		}
		if v == line {
			name = strings.Fields(v)[0]
			if _, ok := objects[name]; ok {
				return nil, errors.New("firewalld 对象名重复，无法核对。")
			}
			objects[name] = []string{}
		} else {
			if name == "" {
				return nil, errors.New("无法读取 firewalld 区域或策略。")
			}
			objects[name] = append(objects[name], v)
		}
	}
	for _, lines := range objects {
		slices.Sort(lines)
	}
	return objects, nil
}
func fwField(lines []string, key string) string {
	for _, line := range lines {
		if value, ok := strings.CutPrefix(line, key+":"); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
func (zones fwObjects) zone(iface string) string {
	for name, lines := range zones {
		if slices.Contains(strings.Fields(fwField(lines, "interfaces")), iface) {
			return name
		}
	}
	return ""
}

type fwSnapshot struct {
	Zones, Policies fwObjects
	Default         string
}

func (fw *firewalldBackend) snapshot(ctx context.Context, permanent bool) (fwSnapshot, error) {
	var snap fwSnapshot
	args := []string{}
	if permanent {
		args = append(args, "--permanent")
	}
	for _, item := range []struct {
		option string
		out    *fwObjects
	}{{"--list-all-zones", &snap.Zones}, {"--list-all-policies", &snap.Policies}} {
		out, err := fw.run(ctx, append(args, item.option)...)
		if err != nil {
			return snap, err
		}
		if *item.out, err = parseFWObjects(out); err != nil {
			return snap, err
		}
	}
	def, err := fw.run(ctx, "--get-default-zone")
	if err != nil {
		return snap, err
	}
	if !validFWZone(def) || len(snap.Zones[def]) == 0 {
		return snap, errors.New("无法识别 firewalld 默认区域。")
	}
	snap.Default = def
	return snap, nil
}

func (s fwSnapshot) digest(p config.WireGuardEgressPolicy) string {
	zone, name := fwNames(p)
	var own []string
	if p.FirewalldOwnZone {
		own = s.Zones[zone]
	}
	return fwHash([]any{fwPolicyXML(p), s.Policies[name], own})
}

func (s fwSnapshot) binding(p, previous config.WireGuardEgressPolicy) (config.WireGuardEgressPolicy, error) {
	zone, name := fwNames(p)
	in, out := s.Zones.zone(p.WireGuard), s.Zones.zone(p.WAN)
	if out == "" {
		out = s.Default
	}
	if previous.FirewalldIn != "" {
		if previous.FirewalldIn != in || previous.FirewalldOut != out || s.digest(previous) != previous.FirewalldDigest {
			return p, errors.New("firewalld 区域绑定或托管对象已被外部修改，未覆盖现有设置。")
		}
		p.FirewalldOwnZone = previous.FirewalldOwnZone
	} else {
		if _, ok := s.Policies[name]; ok {
			return p, errors.New("存在同名非托管策略，未接管。")
		}
		if in == "" {
			if _, ok := s.Zones[zone]; ok {
				return p, errors.New("存在同名非托管区域，未接管。")
			}
			in = zone
			p.FirewalldOwnZone = true
		}
	}
	if !validFWZone(in) || !validFWZone(out) || in == out || in == s.Default {
		return p, errors.New("隧道与公网出口需要独立的 firewalld 区域，不能接管默认区域。")
	}
	if lines, ok := s.Zones[in]; ok && (fwField(lines, "interfaces") != p.WireGuard || fwField(lines, "sources") != "") {
		return p, errors.New("隧道区域还包含其他接口或来源，不能扩大授权范围。")
	}
	p.FirewalldIn, p.FirewalldOut = in, out
	return p, nil
}

// reload 会丢弃仅在运行时存在的配置。只豁免由网络管理器绑定到默认区域的出口接口。
func (s fwSnapshot) consistent(permanent fwSnapshot, wan string) bool {
	if s.Default != permanent.Default || fwHash(s.Policies) != fwHash(permanent.Policies) {
		return false
	}
	if s.Zones.zone(wan) == s.Default && permanent.Zones.zone(wan) == "" {
		lines := slices.Clone(s.Zones[s.Default])
		for i, line := range lines {
			if line == "interfaces: "+wan {
				lines[i] = "interfaces:"
			}
		}
		zones := make(fwObjects, len(s.Zones))
		for k, v := range s.Zones {
			zones[k] = v
		}
		zones[s.Default] = lines
		return fwHash(zones) == fwHash(permanent.Zones)
	}
	return fwHash(s.Zones) == fwHash(permanent.Zones)
}

func (fw *firewalldBackend) status(ctx context.Context, cfg config.ServerConfig, applied bool) (string, string, bool) {
	active, err := fw.active(ctx)
	if err != nil {
		return "unknown", err.Error(), false
	}
	prev := cfg.WireGuardEgress
	if !active {
		if prev.FirewalldIn != "" {
			return "firewalld", "已保存 firewalld 策略，但服务未运行。", false
		}
		return "iptables", "", applied
	}
	if prev.WireGuard != "" && prev.FirewalldIn == "" {
		return "firewalld", "检测到旧 iptables 策略，请先撤销原托管规则。", false
	}
	p, err := makeEgressPolicy(cfg, "80,443", "", "")
	if err != nil {
		return "firewalld", err.Error(), false
	}
	if prev.WireGuard != "" && !sameEgressScope(p, prev) {
		return "firewalld", "网络范围已改变，请撤销原策略后重新预览。", false
	}
	snap, err := fw.snapshot(ctx, false)
	if err != nil {
		return "firewalld", err.Error(), false
	}
	p, err = snap.binding(p, prev)
	if err != nil {
		return "firewalld", err.Error(), false
	}
	detail := p.FirewalldIn + " → " + p.FirewalldOut
	if prev.FirewalldIn != "" {
		if err := fw.verifyActive(ctx, prev); err != nil {
			return "firewalld", err.Error(), false
		}
	}
	if prev.FirewalldIn == "" && p.FirewalldOwnZone {
		detail += "（将新建隧道区域）"
	}
	return "firewalld", detail, prev.FirewalldIn != ""
}

func (fw *firewalldBackend) verifyActive(ctx context.Context, p config.WireGuardEgressPolicy) error {
	_, name := fwNames(p)
	active, err := fw.run(ctx, "--get-active-policies")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(active), name) {
		return errors.New("firewalld 策略未激活，请检查出口和隧道区域绑定。")
	}
	return nil
}

// 所有 XML 属性均来自已规范化的地址池、IP、端口、接口和区域标识符。
// 单次导入完整策略，避免一条条执行时中途生效。保留现有 NAT。
func fwPolicyXML(p config.WireGuardEgressPolicy) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<policy target="CONTINUE" priority="-100"><short>Tunnel VPN</short><ingress-zone name="%s"/><egress-zone name="%s"/>`, p.FirewalldIn, p.FirewalldOut)
	for _, block := range excludedEgressIPv4 {
		fmt.Fprintf(&b, `<rule family="ipv4" priority="-10"><source address="%s"/><destination address="%s"/><reject/></rule>`, p.Pool, block)
	}
	allow := func(proto, port, address string) {
		fmt.Fprintf(&b, `<rule family="ipv4"><source address="%s"/>`, p.Pool)
		if address != "" {
			fmt.Fprintf(&b, `<destination address="%s"/>`, address)
		}
		fmt.Fprintf(&b, `<port port="%s" protocol="%s"/><accept/></rule>`, port, proto)
	}
	for _, pair := range []struct{ proto, ports string }{{"tcp", p.TCP}, {"udp", p.UDP}} {
		if pair.ports != "" {
			for _, port := range strings.Split(pair.ports, ",") {
				allow(pair.proto, port, "")
			}
		}
	}
	if p.DNS != "" {
		for _, ip := range strings.Split(p.DNS, ",") {
			allow("udp", "53", ip)
			allow("tcp", "53", ip)
		}
	}
	b.WriteString("</policy>")
	return b.String()
}

func fwZoneXML(p config.WireGuardEgressPolicy) string {
	return fmt.Sprintf(`<zone><short>Tunnel VPN</short><interface name="%s"/></zone>`, p.WireGuard)
}

type fwEdit struct {
	kind, name, xml string
	create          bool
}

func (fw *firewalldBackend) edit(ctx context.Context, edit fwEdit) error {
	arg := "--delete-" + edit.kind + "=" + edit.name
	if edit.create {
		dir, err := os.MkdirTemp("", "tunnel-firewalld-")
		if err != nil {
			return errors.New("无法创建 firewalld 临时目录。")
		}
		defer os.RemoveAll(dir)
		file := filepath.Join(dir, edit.name+".xml")
		if os.WriteFile(file, []byte(edit.xml), 0600) != nil {
			return errors.New("无法写入 firewalld 临时策略。")
		}
		arg = "--new-" + edit.kind + "-from-file=" + file
	}
	_, err := fw.run(ctx, "--permanent", arg)
	return err
}

func (fw *firewalldBackend) update(ctx context.Context, previous, p config.WireGuardEgressPolicy, removing bool, save func(config.WireGuardEgressPolicy) error) (result error) {
	zone, name := fwNames(p)
	var edits []fwEdit
	if previous.FirewalldIn == "" && p.FirewalldOwnZone {
		edits = append(edits, fwEdit{"zone", zone, fwZoneXML(p), true})
	}
	if previous.FirewalldIn != "" {
		edits = append(edits, fwEdit{"policy", name, fwPolicyXML(previous), false})
	}
	if !removing {
		edits = append(edits, fwEdit{"policy", name, fwPolicyXML(p), true})
	} else if p.FirewalldOwnZone {
		edits = append(edits, fwEdit{"zone", zone, fwZoneXML(p), false})
	}
	// 只回退本次已成功的操作，失败时绝不清空系统规则或删除其他区域。
	var done []fwEdit
	reload := false
	defer func() {
		if result == nil || len(done) == 0 {
			return
		}
		rollback, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		var fail error
		for i := len(done) - 1; i >= 0; i-- {
			edit := done[i]
			edit.create = !edit.create
			if fail = fw.edit(rollback, edit); fail != nil {
				break
			}
		}
		if fail == nil && reload {
			_, fail = fw.run(rollback, "--reload")
		}
		if fail != nil {
			result = fmt.Errorf("%w 防火墙回退未完成，请立即核对托管区域和策略。", result)
		}
	}()
	for _, edit := range edits {
		if err := fw.edit(ctx, edit); err != nil {
			return err
		}
		done = append(done, edit)
	}
	if _, err := fw.run(ctx, "--check-config"); err != nil {
		return err
	}
	reload = true
	if _, err := fw.run(ctx, "--reload"); err != nil {
		return err
	}
	applied, err := fw.snapshot(ctx, false)
	if err != nil {
		return err
	}
	if removing {
		if _, ok := applied.Policies[name]; ok || (p.FirewalldOwnZone && applied.Zones[zone] != nil) {
			return errors.New("未确认 firewalld 已撤销。")
		}
		p = config.WireGuardEgressPolicy{}
	} else {
		rules := applied.Policies[name]
		count := 0
		for _, line := range rules {
			if strings.HasPrefix(line, "rule ") {
				count++
			}
		}
		if fwField(rules, "ingress-zones") != p.FirewalldIn || fwField(rules, "egress-zones") != p.FirewalldOut ||
			count != strings.Count(fwPolicyXML(p), "<rule ") {
			return errors.New("firewalld 未完整加载托管策略。")
		}
		p.FirewalldDigest = applied.digest(p)
		if _, err = applied.binding(p, p); err != nil {
			return err
		}
		if err = fw.verifyActive(ctx, p); err != nil {
			return err
		}
	}
	return save(p)
}

func (s *Server) serveFirewalld(ctx context.Context, w http.ResponseWriter, fw *firewalldBackend, req egressRequest, prev, p config.WireGuardEgressPolicy, remove bool) {
	fail := func(err error) { writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()}) }
	live, err := fw.snapshot(ctx, false)
	if err != nil {
		fail(err)
		return
	}
	permanent, err := fw.snapshot(ctx, true)
	if err != nil {
		fail(err)
		return
	}
	if !live.consistent(permanent, p.WAN) {
		fail(errors.New("firewalld 运行区域或策略与永久配置不同。重载可能丢失临时规则，请先核对差异。"))
		return
	}
	p, err = live.binding(p, prev)
	if err != nil {
		fail(err)
		return
	}
	_, name := fwNames(p)
	if remove && p.FirewalldOwnZone {
		for other, lines := range live.Policies {
			if other != name && (slices.Contains(strings.Fields(fwField(lines, "ingress-zones")), p.FirewalldIn) || slices.Contains(strings.Fields(fwField(lines, "egress-zones")), p.FirewalldIn)) {
				fail(errors.New("其他防火墙策略正在使用 Tunnel 托管区域，不能自动删除。"))
				return
			}
		}
	}
	action := "apply"
	if remove {
		action = "revoke"
	}
	confirmation := fwHash([]any{"firewalld-v1", action, prev, p, live, permanent, fwPolicyXML(p)})
	if strings.HasPrefix(req.Action, "preview") {
		writeJSON(w, http.StatusOK, egressPlan{Backend: "firewalld", Action: action, Policy: p, Parent: name, Confirmation: confirmation})
		return
	}
	if req.Confirmation != confirmation {
		fail(errors.New("防火墙、设备范围或端口已变化，请重新预览并确认。"))
		return
	}
	if !remove && prev.FirewalldIn != "" && fwPolicyXML(p) == fwPolicyXML(prev) {
		if err := fw.verifyActive(ctx, prev); err != nil {
			fail(err)
			return
		}
		s.egress.lastApplied = prev
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": prev})
		return
	}
	if err = fw.update(ctx, prev, p, remove, func(next config.WireGuardEgressPolicy) error {
		if err := s.store.UpdateIf(func(cfg *config.ServerConfig) error {
			if cfg.WireGuardEgress != prev {
				return errors.New("放行设置已变化。")
			}
			if !remove {
				now, e := makeEgressPolicy(*cfg, p.TCP, p.UDP, p.DNS)
				if e != nil || !sameEgressScope(now, p) {
					return errors.New("网络范围已变化。")
				}
			}
			cfg.WireGuardEgress = next
			return nil
		}); err != nil {
			return errors.New("无法保存放行设置，正在回退 firewalld 变更。")
		}
		s.egress.lastApplied = next
		return nil
	}); err != nil {
		s.egress.lastApplied = config.WireGuardEgressPolicy{}
		fail(err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": s.egress.lastApplied})
}
