package wireguard

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

type ClientState string

const (
	ClientDisconnected    ClientState = "disconnected"
	ClientConnecting      ClientState = "connecting"
	ClientConnected       ClientState = "connected"
	ClientReconnecting    ClientState = "reconnecting"
	ClientPendingApproval ClientState = "pending"
	ClientError           ClientState = "error"
)

var ErrClientClosed = errors.New("wireguard client is closed")

type ClientConfig struct {
	InterfaceName string
	PrivateKey    string
	ListenPort    int
	ServerKey     string
	Endpoint      string
	AllowedIPs    []string
	Address4      string
	Address6      string
	Keepalive     time.Duration
}

type ClientBackend interface {
	Connect(context.Context, ClientConfig) error
	Disconnect(context.Context) error
}

type Client struct {
	mu      sync.RWMutex
	backend ClientBackend
	state   ClientState
	lastErr error
	closed  bool
}

func NewClient(backend ClientBackend) (*Client, error) {
	if backend == nil {
		return nil, errors.New("wireguard client backend is required")
	}
	return &Client{backend: backend, state: ClientDisconnected}, nil
}

func (c *Client) State() ClientState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state
}

func (c *Client) LastError() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastErr
}

func (c *Client) Connect(ctx context.Context, cfg ClientConfig) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClientClosed
	}
	if c.state == ClientConnected {
		c.mu.Unlock()
		return nil
	}
	if c.state == ClientConnecting || c.state == ClientReconnecting {
		c.mu.Unlock()
		return errors.New("wireguard client connection is already in progress")
	}
	c.state = ClientConnecting
	c.lastErr = nil
	c.mu.Unlock()

	if err := c.backend.Connect(ctx, cfg); err != nil {
		c.mu.Lock()
		c.state = ClientError
		c.lastErr = err
		c.mu.Unlock()
		return fmt.Errorf("connect wireguard client: %w", err)
	}
	c.mu.Lock()
	c.state = ClientConnected
	c.lastErr = nil
	c.mu.Unlock()
	return nil
}

func (c *Client) Reconnect(ctx context.Context, cfg ClientConfig) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClientClosed
	}
	c.state = ClientReconnecting
	c.lastErr = nil
	c.mu.Unlock()
	if err := c.backend.Disconnect(ctx); err != nil {
		c.mu.Lock()
		c.state = ClientError
		c.lastErr = err
		c.mu.Unlock()
		return fmt.Errorf("disconnect before reconnect: %w", err)
	}
	return c.Connect(ctx, cfg)
}

func (c *Client) Disconnect(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClientClosed
	}
	if c.state == ClientDisconnected {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	if err := c.backend.Disconnect(ctx); err != nil {
		c.mu.Lock()
		c.state = ClientError
		c.lastErr = err
		c.mu.Unlock()
		return fmt.Errorf("disconnect wireguard client: %w", err)
	}
	c.mu.Lock()
	c.state = ClientDisconnected
	c.lastErr = nil
	c.mu.Unlock()
	return nil
}

func (c *Client) Close(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	wasActive := c.state != ClientDisconnected
	c.mu.Unlock()
	if !wasActive {
		return nil
	}
	if err := c.backend.Disconnect(ctx); err != nil {
		return fmt.Errorf("close wireguard client: %w", err)
	}
	c.mu.Lock()
	c.state = ClientDisconnected
	c.lastErr = nil
	c.mu.Unlock()
	return nil
}
