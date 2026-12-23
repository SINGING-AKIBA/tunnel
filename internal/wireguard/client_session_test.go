package wireguard

import (
	"context"
	"errors"
	"slices"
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
	events     *[]string
	err        error
	restoreErr error
}

func (b *sessionNetworkBackend) Apply(context.Context, GlobalPlan) (NetworkSnapshot, error) {
	*b.events = append(*b.events, "network-apply")
	if b.err != nil {
		return nil, b.err
	}
	return sessionSnapshot{backend: b}, nil
}

type sessionSnapshot struct {
	backend *sessionNetworkBackend
}

func (s sessionSnapshot) Restore(context.Context) error {
	*s.backend.events = append(*s.backend.events, "network-restore")
	return s.backend.restoreErr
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

func TestClientSessionDisconnectWithoutProxyDoesNotBlock(t *testing.T) {
	events := []string{}
	client, err := NewClient(&sessionClientBackend{events: &events})
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewClientSession(client, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Connect(context.Background(), ClientConfig{}, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- session.Disconnect(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("disconnect blocked when no application proxy was configured")
	}
}

type failingStartProxy struct {
	startErr error
}

func (p *failingStartProxy) Start() error {
	return p.startErr
}

func (p *failingStartProxy) Serve(context.Context) error {
	return nil
}

func TestClientSessionRollsBackWhenProxyListenerCannotStart(t *testing.T) {
	events := []string{}
	client, err := NewClient(&sessionClientBackend{events: &events})
	if err != nil {
		t.Fatal(err)
	}
	proxy := &failingStartProxy{startErr: errors.New("address already in use")}
	session, err := NewClientSession(client, nil, proxy)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Connect(context.Background(), ClientConfig{}, nil); err == nil {
		t.Fatal("expected proxy listener start failure")
	}
	want := []string{"client-connect", "client-disconnect"}
	if len(events) != len(want) {
		t.Fatalf("events = %#v, want %#v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events = %#v, want %#v", events, want)
		}
	}
}

func TestClientSessionRetriesFailedRestoreBeforeClosingTunnel(t *testing.T) {
	for _, operation := range []string{"disconnect", "close", "start rollback"} {
		t.Run(operation, func(t *testing.T) {
			var events []string
			restoreErr := errors.New("temporary restore failure")
			backend := &sessionNetworkBackend{events: &events, restoreErr: restoreErr}
			client, err := NewClient(&sessionClientBackend{events: &events})
			if err != nil {
				t.Fatal(err)
			}
			manager, err := NewGlobalManager(backend)
			if err != nil {
				t.Fatal(err)
			}
			var proxy AppProxyRunner
			startErr := errors.New("listener unavailable")
			if operation == "start rollback" {
				proxy = &failingStartProxy{startErr: startErr}
			}
			session, err := NewClientSession(client, manager, proxy)
			if err != nil {
				t.Fatal(err)
			}
			err = session.Connect(t.Context(), ClientConfig{}, &GlobalPlan{})
			if proxy != nil {
				if !errors.Is(err, startErr) {
					t.Fatalf("lost setup error: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			} else if operation == "close" {
				err = session.Close(t.Context())
			} else {
				err = session.Disconnect(t.Context())
			}
			if !errors.Is(err, restoreErr) {
				t.Fatalf("lost restore error: %v", err)
			}
			if err := session.Connect(t.Context(), ClientConfig{}, &GlobalPlan{}); err == nil {
				t.Fatal("connected while cleanup was pending")
			}
			backend.restoreErr = nil
			for range 2 {
				if err := session.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			want := []string{"client-connect", "network-apply", "network-restore", "network-restore", "client-disconnect"}
			if !slices.Equal(events, want) || manager.snapshot != nil {
				t.Fatalf("got %v, want %v, pending snapshot=%v", events, want, manager.snapshot != nil)
			}
		})
	}
}
