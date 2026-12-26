package wireguard

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type dnsReply int

const (
	dnsAnswer dnsReply = iota
	dnsTruncated
	dnsNotFound
)

func silentDNS() net.Conn {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_, _ = io.Copy(io.Discard, server)
	}()
	return client
}

// 管道使用 Go 解析器的流式 DNS 帧格式，模拟的上游不会向外部网络发包。
func proxyDNSAnswer(reply dnsReply) net.Conn {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var size [2]byte
		if _, err := io.ReadFull(server, size[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(server, msg); err != nil || len(msg) < 17 {
			return
		}
		end := 12
		for end < len(msg) && msg[end] != 0 {
			end += 1 + int(msg[end])
		}
		if end+5 > len(msg) {
			return
		}
		msg[2], msg[3] = 0x81, 0x80
		msg = msg[:end+5]
		msg[11] = 0 // 去掉查询的 EDNS 附加记录。
		switch reply {
		case dnsTruncated:
			msg[2] |= 2
		case dnsNotFound:
			msg[3] |= 3
		case dnsAnswer:
			msg[7] = 1
			msg = append(msg, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 123)
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(msg)))
		_, _ = server.Write(append(size[:], msg...))
	}()
	return client
}

func TestProxyDNSHealthyPrimaryAvoidsSilentBackup(t *testing.T) {
	var backup atomic.Int32
	r, err := proxyResolver([]string{"192.0.2.1", "192.0.2.2"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		if network == "udp4" && address == "192.0.2.1:53" {
			return proxyDNSAnswer(dnsAnswer), nil
		}
		backup.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for _, name := range []string{"one.tunnel-ci.test.", "two.tunnel-ci.test."} {
		ips, err := r.lookupIPv4(ctx, name)
		if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.123") || backup.Load() != 0 {
			t.Fatalf("%s 解析得到 %v，错误 %v，备用请求 %d 次", name, ips, err, backup.Load())
		}
	}
}

func TestProxyDNSSilentPrimaryFailsOver(t *testing.T) {
	var primary, backup atomic.Int32
	r, err := proxyResolver([]string{"192.0.2.1", "192.0.2.2"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		switch address {
		case "192.0.2.1:53":
			primary.Add(1)
			return silentDNS(), nil
		case "192.0.2.2:53":
			backup.Add(1)
			return proxyDNSAnswer(dnsAnswer), nil
		default:
			t.Errorf("意外的 DNS %s", address)
			return nil, net.ErrClosed
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ips, err := r.lookupIPv4(ctx, "timeout.tunnel-ci.test.")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.123") || primary.Load() != 1 || backup.Load() != 1 {
		t.Fatalf("解析得到 %v，错误 %v，主备请求分别为 %d 和 %d 次", ips, err, primary.Load(), backup.Load())
	}
}

func TestProxyDNSUsesConfiguredServersAndTransport(t *testing.T) {
	var calls []string
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		calls = append(calls, network+" "+address)
		if network == "udp4" {
			return proxyDNSAnswer(dnsTruncated), nil
		}
		return proxyDNSAnswer(dnsAnswer), nil
	}
	r, err := proxyResolver([]string{"192.0.2.1", "192.0.2.2"}, dial)
	if err != nil {
		t.Fatal(err)
	}
	ips, err := r.lookupIPv4(t.Context(), "truncated.tunnel-ci.test.")
	if err != nil || len(ips) != 1 || len(calls) != 2 || calls[0] != "udp4 192.0.2.1:53" || calls[1] != "tcp4 192.0.2.1:53" {
		t.Fatalf("截断重试得到 %v，错误 %v，拨号 %v", ips, err, calls)
	}
	if _, err := proxyResolver([]string{"localhost"}, dial); err == nil {
		t.Fatal("invalid resolver accepted")
	}
}

func TestProxyDNSRecoversWithoutStallingEveryLookup(t *testing.T) {
	var primary, backup atomic.Int32
	var recovered atomic.Bool
	r, err := proxyResolver([]string{"192.0.2.1", "192.0.2.2"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "192.0.2.1:53" {
			primary.Add(1)
			if !recovered.Load() {
				return nil, net.ErrClosed
			}
		} else {
			backup.Add(1)
		}
		return proxyDNSAnswer(dnsAnswer), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.now = func() time.Time { return now }
	lookup := func(name string) {
		t.Helper()
		if ips, err := r.lookupIPv4(t.Context(), name+".tunnel-ci.test."); err != nil || len(ips) != 1 {
			t.Fatalf("解析 %s 得到 %v，错误 %v", name, ips, err)
		}
	}
	lookup("first")
	attempts := primary.Load()
	lookup("second")
	if attempts == 0 || primary.Load() != attempts || backup.Load() != 2 {
		t.Fatalf("冷却期间重复请求了故障 DNS，主请求从 %d 到 %d，备用 %d", attempts, primary.Load(), backup.Load())
	}
	recovered.Store(true)
	now = now.Add(31 * time.Second)
	lookup("third")
	if primary.Load() != attempts+1 || backup.Load() != 2 {
		t.Fatalf("主 DNS 恢复后未重新使用，主备请求为 %d 和 %d", primary.Load(), backup.Load())
	}
}

func TestProxyDNSDialFailureSkipsDuplicatesAndStaysOnTunnel(t *testing.T) {
	var failed atomic.Int32
	dial, err := newProxyDialContext([]string{"192.0.2.1", "192.0.2.1", "192.0.2.2"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		switch network + " " + address {
		case "udp4 192.0.2.1:53":
			failed.Add(1)
			return nil, net.ErrClosed
		case "udp4 192.0.2.2:53":
			return proxyDNSAnswer(dnsAnswer), nil
		case "tcp4 192.0.2.123:443":
			conn, peer := net.Pipe()
			_ = peer.Close()
			return conn, nil
		}
		t.Errorf("意外的拨号 %s %s", network, address)
		return nil, net.ErrClosed
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(t.Context(), "tcp", "site.tunnel-ci.test.:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if failed.Load() != 1 {
		t.Fatalf("主 DNS 拨号失败后重复请求了 %d 次", failed.Load())
	}
}

func TestProxyDNSNotFoundDoesNotFailOver(t *testing.T) {
	var backup atomic.Int32
	r, err := proxyResolver([]string{"192.0.2.1", "192.0.2.2"}, func(_ context.Context, _, address string) (net.Conn, error) {
		if address != "192.0.2.1:53" {
			backup.Add(1)
		}
		return proxyDNSAnswer(dnsNotFound), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		_, err := r.lookupIPv4(t.Context(), "missing.tunnel-ci.test.")
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound || backup.Load() != 0 {
			t.Fatalf("NXDOMAIN 不应触发切换，错误 %v，备用请求 %d 次", err, backup.Load())
		}
	}
}

func TestProxyDNSAllSilentBoundedAndNoDirectFallback(t *testing.T) {
	var attempts atomic.Int32
	servers := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}
	dial, err := newProxyDialContext(servers, func(_ context.Context, network, address string) (net.Conn, error) {
		i := int(attempts.Add(1)) - 1
		if network != "udp4" || i >= len(servers) || address != servers[i]+":53" {
			t.Errorf("意外拨号 %s %s", network, address)
			return nil, net.ErrClosed
		}
		return silentDNS(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = dial(t.Context(), "tcp", "site.tunnel-ci.test.:443")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.Timeout() || time.Since(start) > 7*time.Second || attempts.Load() != 4 {
		t.Fatalf("全部超时的错误 %v，耗时 %v，尝试 %d 次", err, time.Since(start), attempts.Load())
	}
}

func TestProxyDNSCallerCancellationDoesNotDemotePrimary(t *testing.T) {
	var primary, backup atomic.Int32
	r, err := proxyResolver([]string{"192.0.2.1", "192.0.2.2"}, func(_ context.Context, _, address string) (net.Conn, error) {
		if address != "192.0.2.1:53" {
			backup.Add(1)
		} else if primary.Add(1) == 1 {
			return silentDNS(), nil
		}
		return proxyDNSAnswer(dnsAnswer), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = r.lookupIPv4(ctx, "cancel.tunnel-ci.test.")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("未遵守调用方时限，错误 %v，耗时 %v", err, time.Since(start))
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if ips, err := r.lookupIPv4(t.Context(), "retry.tunnel-ci.test."); err != nil || len(ips) != 1 {
				t.Errorf("并发重试失败 %v %v", ips, err)
			}
		})
	}
	wg.Wait()
	if backup.Load() != 0 {
		t.Fatalf("取消查询后不应降级主 DNS，备用请求 %d 次", backup.Load())
	}
}
