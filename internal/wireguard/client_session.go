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

	mu           sync.Mutex
	cancel       context.CancelFunc
	proxyDone    chan error
	applied      bool
	restoreErr   error
	restoreProxy func() error
	proxyStarted bool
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

	if !s.mu.TryLock() {
		return errors.New("client session operation in progress")
	}
	defer s.mu.Unlock()
	if s.cancel != nil {
		return errors.New("client session is already connected")
	}
	if s.restoreErr != nil {
		return s.restoreErr
	}

	if err := s.client.Connect(ctx, clientConfig); err != nil {
		return err
	}
	if s.network != nil {
		var err error
		s.applied, err = s.network.apply(ctx, *plan)
		if err != nil {
			err = fmt.Errorf("apply global network policy: %w", err)
			if s.applied {
				s.restoreErr = err
				return err
			}
			return errors.Join(err, s.disconnectLocked(context.Background(), false))
		}
	}

	if starter, ok := s.proxy.(interface{ Start() error }); ok {
		if err := starter.Start(); err != nil {
			return errors.Join(fmt.Errorf("start application proxy listeners: %w", err), s.disconnectLocked(context.Background(), false))
		}
		s.proxyStarted = true
	}
	// 仅本地端口全部就绪后接管系统代理。恢复失败时保留句柄以便重试。
	if active, ok := s.proxy.(interface{ Activate() (func() error, error) }); ok {
		restore, err := active.Activate()
		s.restoreProxy = restore
		if err != nil {
			return errors.Join(err, s.disconnectLocked(context.Background(), false))
		}
	}
	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	s.cancel = sessionCancel
	if s.proxy != nil {
		proxyDone := make(chan error, 1)
		s.proxyDone = proxyDone
		go func() {
			err := s.proxy.Serve(sessionCtx)
			if err == nil && sessionCtx.Err() == nil {
				err = errors.New("application proxy stopped unexpectedly")
			}
			proxyDone <- err
			if sessionCtx.Err() == nil {
				s.mu.Lock()
				defer s.mu.Unlock()
				if s.proxyDone == proxyDone {
					_ = s.disconnectLocked(context.Background(), false)
				}
			}
		}()
	}
	return nil
}

// RestoreError returns the last policy restoration failure until cleanup succeeds.
func (s *ClientSession) RestoreError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreErr
}

// Disconnect stops the application proxy, restores network policy, and then
// disconnects the WireGuard client. It is safe to call while disconnected.
func (s *ClientSession) Disconnect(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disconnectLocked(ctx, false)
}

func (s *ClientSession) disconnectLocked(ctx context.Context, closeClient bool) error {
	if s.restoreProxy != nil {
		if err := s.restoreProxy(); err != nil {
			s.restoreErr = fmt.Errorf("恢复系统代理失败: %w", err)
			return s.restoreErr
		}
		s.restoreProxy = nil
		s.restoreErr = nil
	}
	cancel := s.cancel
	proxyDone := s.proxyDone
	s.cancel = nil
	s.proxyDone = nil

	var proxyErr error
	if cancel != nil {
		cancel()
		if proxyDone != nil {
			if err := <-proxyDone; err != nil && !errors.Is(err, context.Canceled) {
				proxyErr = fmt.Errorf("stop application proxy: %w", err)
			}
		}
	}
	if cancel != nil || s.proxyStarted {
		s.proxyStarted = false
		if closer, ok := s.proxy.(interface{ Close() error }); ok {
			if err := closer.Close(); err != nil {
				proxyErr = errors.Join(proxyErr, fmt.Errorf("close application proxy listeners: %w", err))
			}
		}
	}
	if s.applied {
		if err := s.network.Restore(ctx); err != nil {
			// Restoring routes and DNS may require the original interface.
			s.restoreErr = fmt.Errorf("restore global network policy: %w", err)
			return errors.Join(proxyErr, s.restoreErr)
		}
		s.restoreErr = nil
		s.applied = false
	}
	if closeClient {
		return errors.Join(proxyErr, s.client.Close(ctx))
	}
	return errors.Join(proxyErr, s.client.Disconnect(ctx))
}

// Close disconnects the session and closes the underlying client state machine.
func (s *ClientSession) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disconnectLocked(ctx, true)
}
