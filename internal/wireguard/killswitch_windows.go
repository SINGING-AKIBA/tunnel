//go:build windows

package wireguard

import (
	"fmt"
	"net/netip"
	"os"
	"sync"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// WFP 动态会话随进程退出释放。所有允许规则只作用于当前子层，保留系统防火墙的拒绝权。
func protectWindowsTraffic(luid winipcfg.LUID, p GlobalPlan, control netip.AddrPort) (func() error, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		return nil, fmt.Errorf("读取 Tunnel 程序标识: %w", err)
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	s, err := wf.New(&wf.Options{Name: "Tunnel VPN", Dynamic: true})
	if err != nil {
		return nil, fmt.Errorf("打开 WFP 动态会话失败，请检查管理员权限和 BFE 服务: %w", err)
	}
	// wf.Session.Close 即使出错也会清空句柄。保留首次错误，避免再次调用误报成功。
	closeSession := sync.OnceValue(func() error {
		if err := s.Close(); err != nil {
			return fmt.Errorf("关闭 WFP 动态会话失败，请退出客户端以释放规则: %w", err)
		}
		return nil
	})
	layer := &wf.Sublayer{ID: wf.SublayerID(guid), Name: "Tunnel VPN", Weight: 0xffff}
	if err = s.AddSublayer(layer); err != nil {
		return closeSession, err
	}
	for _, r := range windowsGlobalRules(uint64(luid), appID, p, control) {
		id, err := windows.GenerateGUID()
		if err != nil {
			return closeSession, err
		}
		r.ID = wf.RuleID(id)
		r.Sublayer = layer.ID
		if err = s.AddRule(r); err != nil {
			return closeSession, fmt.Errorf("安装 WFP 规则 %s: %w", r.Name, err)
		}
	}
	return closeSession, nil
}

func windowsGlobalRules(luid uint64, appID string, p GlobalPlan, control netip.AddrPort) []*wf.Rule {
	var rules []*wf.Rule
	eq := func(field wf.FieldID, value any) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: value}
	}
	add := func(layer wf.LayerID, name string, weight uint64, action wf.Action, conditions ...*wf.Match) {
		rules = append(rules, &wf.Rule{Layer: layer, Name: "Tunnel " + name, Weight: weight, Action: action, Conditions: conditions})
	}
	// 仅本程序的实际 UDP 对端和 TCP 控制连接可以绕过隧道。
	allowServer := func(remote netip.AddrPort, proto wf.IPProto) {
		add(wf.LayerALEAuthConnectV4, "server", 50, wf.ActionPermit,
			eq(wf.FieldALEAppID, appID), eq(wf.FieldIPProtocol, proto),
			eq(wf.FieldIPRemoteAddress, remote.Addr()), eq(wf.FieldIPRemotePort, remote.Port()))
	}
	allowServer(p.Endpoint, wf.IPProtoUDP)
	allowServer(control, wf.IPProtoTCP)
	tunnel := eq(wf.FieldIPLocalInterface, luid)
	for _, proto := range []wf.IPProto{wf.IPProtoTCP, wf.IPProtoUDP} {
		port := eq(wf.FieldIPRemotePort, uint16(53))
		protocol := eq(wf.FieldIPProtocol, proto)
		for _, dns := range p.DNSServers {
			add(wf.LayerALEAuthConnectV4, "tunnel DNS", 40, wf.ActionPermit, tunnel, protocol, port, eq(wf.FieldIPRemoteAddress, dns))
		}
		add(wf.LayerALEAuthConnectV4, "other DNS", 30, wf.ActionBlock, protocol, port)
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthRecvAcceptV4} {
		add(layer, "Wintun", 20, wf.ActionPermit, tunnel)
		add(layer, "DHCPv4", 20, wf.ActionPermit, eq(wf.FieldIPProtocol, wf.IPProtoUDP),
			eq(wf.FieldIPLocalPort, uint16(68)), eq(wf.FieldIPRemotePort, uint16(67)))
	}
	// 局域网仅出站可用，优先级低于 DNS 限制。
	for _, prefix := range p.directLAN(control.Addr()) {
		add(wf.LayerALEAuthConnectV4, "LAN", 10, wf.ActionPermit, eq(wf.FieldIPRemoteAddress, prefix))
	}
	// IPv6 首期只保留本机回环。所有例外安装完成后再应用兜底拒绝。
	layers := []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6, wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6}
	for _, layer := range layers {
		add(layer, "loopback", 45, wf.ActionPermit, &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback})
	}
	for _, layer := range layers {
		add(layer, "kill switch", 1, wf.ActionBlock)
	}
	return rules
}
