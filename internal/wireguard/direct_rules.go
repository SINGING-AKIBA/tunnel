package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"go4.org/netipx"
)

// 仅对明确选择的域名和 IPv4 目的地直连，不用系统 DNS 猜测代理域名的归属。
type DirectRules struct {
	domains map[string]bool
	ranges  *netipx.IPSet
}

var lanIPv4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

func ParseDirectRules(lan bool, raw string) (*DirectRules, error) {
	if len(raw) > 512*1024 {
		return nil, errors.New("直连规则最多 512 KiB")
	}
	d := &DirectRules{domains: map[string]bool{}}
	var b netipx.IPSetBuilder
	if lan {
		for _, p := range lanIPv4 {
			b.AddPrefix(p)
		}
		b.AddPrefix(netip.MustParsePrefix("127.0.0.0/8"))
		d.domains["local"] = true
		d.domains["localhost"] = true
	}
	items := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '，' || r == ' ' || r == '\t' || r == '\r' || r == '\n' })
	if len(items) > 16384 {
		return nil, errors.New("直连规则不能超过 16384 项")
	}
	for i, item := range items {
		bad := fmt.Errorf("第 %d 条直连规则无效，请填写域名后缀、IPv4 或 IPv4 CIDR", i+1)
		if ip, err := netip.ParseAddr(item); err == nil && ip.Is4() {
			b.Add(ip)
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil && p.Addr().Is4() && p.Bits() > 0 && p == p.Masked() {
			b.AddPrefix(p)
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(item, "."), "."))
		if len(host) > 253 || strings.Trim(host, ".0123456789") == "" {
			return nil, bad
		}
		labels := strings.Split(host, ".")
		if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
			return nil, bad
		}
		for _, label := range labels {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, bad
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return nil, bad
				}
			}
		}
		d.domains[host] = true
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, err
	}
	d.ranges = set
	return d, nil
}

func (d *DirectRules) match(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		return d.ranges.Contains(ip.Unmap())
	}
	for {
		if d.domains[host] {
			return true
		}
		_, tail, more := strings.Cut(host, ".")
		if !more {
			return false
		}
		host = tail
	}
}

func (d *DirectRules) wrap(tunnel, direct proxyDialFunc) proxyDialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if d.match(host) {
			return direct(ctx, network, address)
		}
		return tunnel(ctx, network, address)
	}
}

// PAC 不调用 dnsResolve，避免将未命中的域名泄露给系统 DNS。
// 对应 IP 的分流由代理在获得隧道 DNS 响应后处理。
func (d *DirectRules) PAC(proxy string) string {
	domains, _ := json.Marshal(d.domains)
	target, _ := json.Marshal("PROXY " + proxy)
	return `function FindProxyForURL(url, host) {
  var rules = ` + string(domains) + `;
  host = host.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]") return "DIRECT";
  while (host) {
    if (Object.prototype.hasOwnProperty.call(rules, host)) return "DIRECT";
    var i = host.indexOf(".");
    if (i < 0) break;
    host = host.substring(i+1);
  }
  return ` + string(target) + `;
}`
}
