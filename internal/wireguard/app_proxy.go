package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"tunnel/internal/proxy"
)

type AppProxyConfig struct {
	// 用户态隧道提供只接受 IP 地址的底层拨号器；域名统一经隧道 DNS 解析。
	TunnelDial      func(context.Context, string, string) (net.Conn, error)
	Direct          *DirectRules
	InterfaceName   string
	DNSServers      []string
	SOCKS5Addr      string
	HTTPConnectAddr string
	Credentials     *proxy.Credentials
}

type AppProxy struct {
	mu            sync.Mutex
	socks         *proxy.Server
	http          *proxy.Server
	socksAddr     string
	httpAddr      string
	socksListener net.Listener
	httpListener  net.Listener
}

func NewAppProxy(cfg AppProxyConfig) (*AppProxy, error) {
	if cfg.SOCKS5Addr == "" && cfg.HTTPConnectAddr == "" {
		return nil, errors.New("at least one application proxy listen address is required")
	}
	var dial proxyDialFunc
	var err error
	if cfg.TunnelDial != nil {
		dial, err = routedDialContext(cfg.DNSServers, cfg.TunnelDial, cfg.Direct)
	} else {
		dial, err = NewInterfaceDialContext(cfg.InterfaceName, cfg.DNSServers...)
	}
	if err != nil {
		return nil, err
	}
	if cfg.Direct != nil {
		dial = cfg.Direct.wrap(dial, (&net.Dialer{}).DialContext)
	}
	result := &AppProxy{socksAddr: cfg.SOCKS5Addr, httpAddr: cfg.HTTPConnectAddr}
	if cfg.SOCKS5Addr != "" {
		result.socks, err = proxy.NewServer(proxy.Config{
			ListenAddr:  cfg.SOCKS5Addr,
			DialContext: dial,
			Credentials: cfg.Credentials,
		})
		if err != nil {
			return nil, fmt.Errorf("create SOCKS5 proxy: %w", err)
		}
	}
	// proxy.Server 按连接首字节识别协议，相同地址只需绑定一次。
	if cfg.HTTPConnectAddr != "" && cfg.HTTPConnectAddr != cfg.SOCKS5Addr {
		result.http, err = proxy.NewServer(proxy.Config{
			ListenAddr:  cfg.HTTPConnectAddr,
			DialContext: dial,
			Credentials: cfg.Credentials,
		})
		if err != nil {
			return nil, fmt.Errorf("create HTTP proxy: %w", err)
		}
	}
	return result, nil
}

// Start binds every configured local listener before the VPN session is
// reported as connected. This prevents a successful UI state with a failed
// local proxy port.
func (p *AppProxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.socksListener != nil || p.httpListener != nil {
		return nil
	}
	var socksListener, httpListener net.Listener
	var err error
	if p.socks != nil {
		socksListener, err = net.Listen("tcp", p.socksAddr)
		if err != nil {
			return fmt.Errorf("无法监听代理 %s，请检查端口是否被其他程序占用或更换端口: %w", p.socksAddr, err)
		}
	}
	if p.http != nil {
		httpListener, err = net.Listen("tcp", p.httpAddr)
		if err != nil {
			if socksListener != nil {
				_ = socksListener.Close()
			}
			return fmt.Errorf("无法监听 HTTP 代理 %s，请检查端口是否被其他程序占用或更换端口: %w", p.httpAddr, err)
		}
	}
	p.socksListener = socksListener
	p.httpListener = httpListener
	return nil
}

func (p *AppProxy) Serve(ctx context.Context) error {
	if err := p.Start(); err != nil {
		return err
	}
	p.mu.Lock()
	socksListener, httpListener := p.socksListener, p.httpListener
	p.mu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	serve := func(server *proxy.Server, listener net.Listener) {
		if server == nil || listener == nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := server.Serve(ctx, listener); err != nil && ctx.Err() == nil {
				errs <- err
				cancel()
			}
		}()
	}
	serve(p.socks, socksListener)
	serve(p.http, httpListener)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case err := <-errs:
		<-done
		return err
	case <-ctx.Done():
		<-done
		return nil
	case <-done:
		return nil
	}
}

func (p *AppProxy) Close() error {
	p.mu.Lock()
	socksListener, httpListener := p.socksListener, p.httpListener
	p.socksListener, p.httpListener = nil, nil
	p.mu.Unlock()
	var firstErr error
	if socksListener != nil {
		if err := socksListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
	}
	if httpListener != nil {
		if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
