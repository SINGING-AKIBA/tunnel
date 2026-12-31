package wireguard

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
)

func TestProxyDirectRules(t *testing.T) {
	r, err := ParseDirectRules(true, "Example.org, .cn\n203.0.113.0/24\n198.51.100.3")
	if err != nil {
		t.Fatal(err)
	}
	for h, want := range map[string]bool{"EXAMPLE.ORG.": true, "docs.example.org": true, "notexample.org": false, "example.org.test": false, "cn.test": false, "x.cn": true, "127.0.0.1": true, "10.2.1.3": true, "172.31.1.1": true, "172.32.1.1": false, "printer.local": true, "198.51.100.3": true, "198.51.100.4": false, "203.0.113.2": true, "::1": false} {
		if r.match(h) != want {
			t.Errorf("路由匹配错误 %s", h)
		}
	}
	for _, raw := range []string{"*", "0.0.0.0/0", "1.2.3.4/24", "http://example.org", "example.org:80", "127.1", "x..net", "x\\\"net", "x.home.123"} {
		if _, err := ParseDirectRules(false, raw); err == nil {
			t.Error(raw)
		}
	}
	defaults, _ := ParseDirectRules(false, "")
	if defaults.match("10.0.0.1") || defaults.match("localhost") {
		t.Fatal("默认启用直连")
	}
	script := r.PAC("127.0.0.1:1234")
	if strings.Contains(script, "dnsResolve") || strings.Contains(script, "; DIRECT") || !strings.Contains(script, "example.org") {
		t.Fatal(script)
	}
	var calls []string
	fake := func(name string) proxyDialFunc {
		return func(context.Context, string, string) (net.Conn, error) {
			calls = append(calls, name)
			return nil, errors.New("断开")
		}
	}
	dial := r.wrap(fake("tunnel"), fake("direct"))
	for _, a := range []string{"vpn.test:443", "10.0.0.1:80", "www.example.org:443", "notexample.org:443"} {
		_, _ = dial(t.Context(), "tcp", a)
	}
	if !slices.Equal(calls, []string{"tunnel", "direct", "direct", "tunnel"}) {
		t.Fatal(calls)
	}
}

type activatedProxy struct {
	sessionProxy
	activationErr, restoreErr error
}

func (p *activatedProxy) Start() error { *p.events = append(*p.events, "listen"); return nil }
func (p *activatedProxy) Close() error { *p.events = append(*p.events, "close"); return nil }
func (p *activatedProxy) Activate() (func() error, error) {
	*p.events = append(*p.events, "set")
	return func() error { *p.events = append(*p.events, "restore"); return p.restoreErr }, p.activationErr
}

func TestProxyActivationRestoresBeforeClosing(t *testing.T) {
	for _, failed := range []bool{false, true} {
		events := []string{}
		c, _ := NewClient(&sessionClientBackend{events: &events})
		p := &activatedProxy{sessionProxy: sessionProxy{events: &events, started: make(chan struct{})}, restoreErr: errors.New("busy")}
		if failed {
			p.activationErr = errors.New("set failed")
		}
		s, _ := NewClientSession(c, nil, p)
		err := s.Connect(t.Context(), ClientConfig{}, nil)
		if failed != (err != nil) {
			t.Fatal(err)
		}
		if !failed {
			<-p.started
			if s.Disconnect(t.Context()) == nil {
				t.Fatal("恢复失败未上报")
			}
		}
		if s.RestoreError() == nil || slices.Contains(events, "close") {
			t.Fatal(events)
		}
		p.restoreErr = nil
		if err := s.Disconnect(t.Context()); err != nil {
			t.Fatal(err)
		}
		want := []string{"client-connect", "listen", "set", "proxy-start", "restore", "restore", "proxy-stop", "close", "client-disconnect"}
		if failed {
			want = []string{"client-connect", "listen", "set", "restore", "restore", "close", "client-disconnect"}
		}
		if !slices.Equal(events, want) {
			t.Fatal(events)
		}
	}
}
