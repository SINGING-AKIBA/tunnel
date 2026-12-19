package diagnostics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Call 的目标只来自本地配对文件，AI 只能选择已有的设备名和固定任务。
func (d Device) Call(ctx context.Context, name string) (Result, error) {
	if _, ok := Tasks[name]; !ok {
		return Result{}, errors.New("未知诊断任务")
	}
	host, port, err := net.SplitHostPort(d.Address)
	if err != nil || host == "" || port == "" || strings.ContainsAny(d.Address, "/@?#%\\") || len(d.Token) != 64 {
		return Result{}, errors.New("诊断设备地址或凭据无效")
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return Result{}, errors.New("无效的 IPv6 地址")
		}
	}
	cert, err := x509.ParseCertificate(d.Certificate)
	if err != nil {
		return Result{}, errors.New("诊断证书无效")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName, RootCAs: roots},
		DisableKeepAlives: true, DisableCompression: true,
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+d.Address+"/v1/"+name, nil)
	if err != nil {
		return Result{}, errors.New("诊断地址无效")
	}
	req.Header.Set("Authorization", "Bearer "+d.Token)
	// 直接 RoundTrip，禁止重定向或继承系统 HTTP 代理。
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		return Result{}, errors.New("无法建立安全连接，请检查地址、授权期限和配对证书")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("诊断请求失败 (HTTP %d)", resp.StatusCode)
	}
	var result Result
	if err := json.NewDecoder(io.LimitReader(resp.Body, 7*maxOutput)).Decode(&result); err != nil || len(result.Output) > maxOutput {
		return Result{}, errors.New("无效的诊断结果")
	}
	return result, nil
}
