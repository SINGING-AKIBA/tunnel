package client

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"go4.org/netipx"
)

// 只在用户手动更新时下载公开的分配表，预览本身不更改代理或配置。
const apnicDelegations = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"

func (d *Dashboard) handleProxyRegion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "仅支持 POST"})
		return
	}
	if err := http.NewCrossOriginProtection().Check(r); err != nil || r.Header.Get("X-Tunnel-Region") != "CN" {
		writeJSON(w, 403, map[string]string{"error": "请从本机客户端操作"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), "GET", apnicDelegations, nil)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "无法创建地区数据请求"})
		return
	}
	client := http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 15 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err == nil {
		defer res.Body.Close()
		if res.StatusCode == http.StatusOK {
			ranges, e := apnicCN(res.Body)
			if e == nil {
				w.Header().Set("Cache-Control", "no-store")
				writeJSON(w, 200, map[string]any{"ranges": ranges})
				return
			}
		}
	}
	writeJSON(w, 502, map[string]string{"error": "无法完整读取 APNIC 分配表。保留原规则，请稍后再试。"})
}

// APNIC 每条 IPv4 记录是起点和地址数量，不一定恰好等于一个 CIDR。
// https://www.apnic.net/about-apnic/corporate-documents/documents/resource-guidelines/rir-statistics-exchange-format/
func apnicCN(r io.Reader) ([]string, error) {
	limited := &io.LimitedReader{R: r, N: 16 << 20}
	sc := bufio.NewScanner(limited)
	var b netipx.IPSetBuilder
	var want, count int
	invalid := errors.New("APNIC 分配表无效")
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "apnic|") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) < 6 || f[2] != "ipv4" {
			continue
		}
		if f[5] == "summary" && f[1] == "*" {
			want, _ = strconv.Atoi(f[4])
			continue
		}
		count++
		if f[1] != "CN" {
			continue
		}
		if len(f) < 7 || (f[6] != "allocated" && f[6] != "assigned") {
			return nil, invalid
		}
		start, e := netip.ParseAddr(f[3])
		n, err := strconv.ParseUint(f[4], 10, 32)
		if e != nil || !start.Is4() || !start.IsGlobalUnicast() || start.IsPrivate() || err != nil || n == 0 || n > 1<<24 {
			return nil, invalid
		}
		ip := start.As4()
		last := uint64(binary.BigEndian.Uint32(ip[:])) + n - 1
		if last > 0xffffffff {
			return nil, invalid
		}
		binary.BigEndian.PutUint32(ip[:], uint32(last))
		b.AddRange(netipx.IPRangeFrom(start, netip.AddrFrom4(ip)))
	}
	if limited.N == 0 || sc.Err() != nil || count != want || want <= 0 {
		return nil, invalid
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, invalid
	}
	var result []string
	for _, p := range set.Prefixes() {
		if p.Bits() < 8 || p.Addr().IsPrivate() || !p.Addr().IsGlobalUnicast() {
			return nil, invalid
		}
		result = append(result, p.String())
	}
	if len(result) == 0 || len(result) > 16384 {
		return nil, invalid
	}
	return result, nil
}
