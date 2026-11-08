package wireguard

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"tunnel/internal/proxy"
)

type AppProxyConfig struct {
	InterfaceName   string
	SOCKS5Addr      string
	HTTPConnectAddr string
	Credentials     *proxy.Credentials
}

type AppProxy struct {
	socks *proxy.Server
	http  *proxy.Server
}

func NewAppProxy(cfg AppProxyConfig) (*AppProxy, error) {
	if cfg.SOCKS5Addr == "" && cfg.HTTPConnectAddr == "" {
		return nil, errors.New("at least one application proxy listen address is required")
	}
	dial, err := NewInterfaceDialContext(cfg.InterfaceName)
	if err != nil {
		return nil, err
	}
	result := &AppProxy{}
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
	if cfg.HTTPConnectAddr != "" {
		if cfg.HTTPConnectAddr == cfg.SOCKS5Addr {
			return nil, errors.New("SOCKS5 and HTTP proxy addresses must differ")
		}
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

func (p *AppProxy) Serve(ctx context.Context) error {
	if p.socks == nil && p.http == nil {
		return errors.New("application proxy has no listeners")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	serve := func(server *proxy.Server) {
		if server == nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := server.ListenAndServe(ctx); err != nil && ctx.Err() == nil {
				errs <- err
				cancel()
			}
		}()
	}
	serve(p.socks)
	serve(p.http)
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
