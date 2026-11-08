package wireguard

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type sessionClientBackend struct {
	mu     sync.Mutex
	events *[]string
}

func (b *sessionClientBackend) Connect(context.Context, ClientConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	*b.events = append(*b.events, "client-connect")
	return nil
}

func (b *sessionClientBackend) Disconnect(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	*b.events = append(*b.events, "client-disconnect")
	return nil
}

type sessionNetworkBackend struct {
	events *[]string
	err    error
}

func (b *sessionNetworkBackend) Apply(context.Context, GlobalPlan) (NetworkSnapshot, error) {
	*b.events = append(*b.events, "network-apply")
	if b.err != nil {
		return nil, b.err
	}
	return sessionSnapshot{events: b.events}, nil
}

type sessionSnapshot struct {
	events *[]string
}

func (s sessionSnapshot) Restore(context.Context) error {
	*s.events = append(*s.events, "network-restore")
	return nil
}

type sessionProxy struct {
	events  *[]string
	started chan struct{}
}

func (p *sessionProxy) Serve(ctx context.Context) error {
	*p.events = append(*p.events, "proxy-start")
	close(p.started)
	<-ctx.Done()
	*p.events = append(*p.events, "proxy-stop")
	return nil
}

func TestClientSessionOrdersLifecycleAndRestores(t *testing.T) {
	events := []string{}
	clientBackend := &sessionClientBackend{events: &events}
	client, err := NewClient(clientBackend)
	if err != nil {
		t.Fatal(err)
	}
	network, err := NewGlobalManager(&sessionNetworkBackend{events: &events})
	if err != nil {
		t.Fatal(err)
	}
	proxy := &sessionProxy{events: &events, started: make(chan struct{})}
	session, err := NewClientSession(client, network, proxy)
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Connect(context.Background(), ClientConfig{}, &GlobalPlan{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-proxy.started:
	case <-time.After(time.Second):
		t.Fatal("application proxy did not start")
	}
	if err := session.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}

	want := []string{
		"client-connect",
		"network-apply",
		"proxy-start",
		"proxy-stop",
		"network-restore",
		"client-disconnect",
	}
	if len(events) != len(want) {
		t.Fatalf("events = %#v, want %#v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events = %#v, want %#v", events, want)
		}
	}
}

func TestClientSessionRollsBackWhenNetworkApplyFails(t *testing.T) {
	events := []string{}
	client, err := NewClient(&sessionClientBackend{events: &events})
	if err != nil {
		t.Fatal(err)
	}
	network, err := NewGlobalManager(&sessionNetworkBackend{
		events: &events,
		err:    errors.New("network unavailable"),
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewClientSession(client, network, nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Connect(context.Background(), ClientConfig{}, &GlobalPlan{}); err == nil {
		t.Fatal("expected network apply failure")
	}
	want := []string{"client-connect", "network-apply", "client-disconnect"}
	if len(events) != len(want) {
		t.Fatalf("events = %#v, want %#v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events = %#v, want %#v", events, want)
		}
	}
}

func TestClientSessionRequiresMatchingNetworkPlan(t *testing.T) {
	client, err := NewClient(&sessionClientBackend{events: &[]string{}})
	if err != nil {
		t.Fatal(err)
	}
	network, err := NewGlobalManager(&sessionNetworkBackend{events: &[]string{}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewClientSession(client, network, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Connect(context.Background(), ClientConfig{}, nil); err == nil {
		t.Fatal("expected missing global plan rejection")
	}
}
