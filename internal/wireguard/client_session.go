package wireguard

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// AppProxyRunner is the lifecycle surface required to run an application proxy
// after the WireGuard tunnel and network policy are active.
type AppProxyRunner interface {
	Serve(context.Context) error
}

// ClientSession composes the WireGuard client, optional global network policy,
// and optional application proxy into one transactional lifecycle.
//
// Connect establishes the tunnel first, applies the network policy second, and
// starts the application proxy last. Disconnect reverses that order so proxy
// listeners cannot outlive the protected network state.
type ClientSession struct {
	client  *Client
	network *GlobalManager
	proxy   AppProxyRunner

	mu         sync.Mutex
	connecting bool
	cancel     context.CancelFunc
	proxyDone  chan error
	applied    bool
}

// NewClientSession creates a lifecycle coordinator. network and proxy are
// optional, but a network plan must be supplied when network is configured.
func NewClientSession(client *Client, network *GlobalManager, proxy AppProxyRunner) (*ClientSession, error) {
	if client == nil {
		return nil, errors.New("client session requires a client")
	}
	return &ClientSession{
		client:  client,
		network: network,
		proxy:   proxy,
	}, nil
}

// Connect starts the session and returns only after the tunnel and network
// policy are ready. The operation context is not retained after setup.
func (s *ClientSession) Connect(ctx context.Context, clientConfig ClientConfig, plan *GlobalPlan) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if (s.network == nil) != (plan == nil) {
		return errors.New("client session network and global plan must be provided together")
	}

	s.mu.Lock()
	if s.cancel != nil || s.connecting {
		s.mu.Unlock()
		return errors.New("client session is already connected")
	}
	s.connecting = true
	s.mu.Unlock()
	finishConnect := func() {
		s.mu.Lock()
		s.connecting = false
		s.mu.Unlock()
	}

	if err := s.client.Connect(ctx, clientConfig); err != nil {
		finishConnect()
		return err
	}

	applied := false
	rollback := func() {
		if applied {
			_ = s.network.Restore(context.Background())
		}
		_ = s.client.Disconnect(context.Background())
	}
	if s.network != nil {
		if err := s.network.Apply(ctx, *plan); err != nil {
			rollback()
			finishConnect()
			return fmt.Errorf("apply global network policy: %w", err)
		}
		applied = true
	}

	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	if starter, ok := s.proxy.(interface{ Start() error }); ok {
		if err := starter.Start(); err != nil {
			sessionCancel()
			rollback()
			finishConnect()
			return fmt.Errorf("start application proxy listeners: %w", err)
		}
	}
	var proxyDone chan error
	if s.proxy != nil {
		proxyDone = make(chan error, 1)
	}

	s.mu.Lock()
	if s.cancel != nil {
		s.mu.Unlock()
		sessionCancel()
		if closer, ok := s.proxy.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
		rollback()
		finishConnect()
		return errors.New("client session is already connected")
	}
	s.connecting = false
	s.cancel = sessionCancel
	s.proxyDone = proxyDone
	s.applied = applied
	s.mu.Unlock()

	if s.proxy != nil {
		go func() {
			err := s.proxy.Serve(sessionCtx)
			if err == nil && sessionCtx.Err() == nil {
				err = errors.New("application proxy stopped unexpectedly")
			}
			proxyDone <- err
			if sessionCtx.Err() == nil {
				_ = s.Disconnect(context.Background())
			}
		}()
	}
	return nil
}

// Disconnect stops the application proxy, restores network policy, and then
// disconnects the WireGuard client. It is safe to call while disconnected.
func (s *ClientSession) Disconnect(ctx context.Context) error {
	s.mu.Lock()
	cancel := s.cancel
	proxyDone := s.proxyDone
	applied := s.applied
	s.cancel = nil
	s.proxyDone = nil
	s.applied = false
	s.mu.Unlock()

	var firstErr error
	if cancel != nil {
		cancel()
		if proxyDone != nil {
			if err := <-proxyDone; err != nil && !errors.Is(err, context.Canceled) {
				firstErr = fmt.Errorf("stop application proxy: %w", err)
			}
		}
		if closer, ok := s.proxy.(interface{ Close() error }); ok {
			if err := closer.Close(); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("close application proxy listeners: %w", err)
			}
		}
	}
	if applied {
		if err := s.network.Restore(ctx); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("restore global network policy: %w", err)
		}
	}
	if err := s.client.Disconnect(ctx); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("disconnect wireguard client: %w", err)
	}
	return firstErr
}

// Close disconnects the session and closes the underlying client state machine.
func (s *ClientSession) Close(ctx context.Context) error {
	disconnectErr := s.Disconnect(ctx)
	closeErr := s.client.Close(ctx)
	return errors.Join(disconnectErr, closeErr)
}
