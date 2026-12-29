package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
)

func runLinux(ctx context.Context, source io.Reader) error {
	if runtime.GOOS != "linux" || os.Getenv("GITHUB_ACTIONS") != "true" {
		return errors.New("runner mode is only for the Linux Actions test job")
	}
	var s session
	if err := json.NewDecoder(io.LimitReader(source, 4096)).Decode(&s); err != nil || s.Probe == "" || s.Host == "" || s.Token == "" || s.Pin == "" {
		return errors.New("missing temporary lab session")
	}
	for _, p := range []int{s.TCP, s.UDP, s.Control, s.Panel, s.Endpoint, s.Framed} {
		if p < 1 || p > 65535 {
			return errors.New("invalid session port")
		}
	}
	dir, err := os.MkdirTemp("", "lab-runner-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cfg := config.DefaultServerConfig()
	setup, stop := context.WithTimeout(ctx, 60*time.Second)
	cli, err := s.connectRunner(setup, dir, cfg.BindPort, cfg.DashboardPort, cfg.WireGuardListenPort)
	stop()
	if err != nil {
		return errors.New("could not connect to the desktop via the temporary TCP mapping")
	}
	defer cli.Close()
	fmt.Println("Reverse TCP and framed UDP ready")
	udp := make(chan error, 1)
	go func() { udp <- s.connectUDP(ctx, cfg.WireGuardListenPort) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-udp:
			fmt.Println("UDP probe stopped. Using Tunnel datagram framing.")
		case <-tick.C:
			if cli.Status() == client.StatusOnline {
				last = time.Now()
			}
			if time.Since(last) > 30*time.Second {
				fmt.Println("Desktop disconnected. Shutting down.")
				return nil
			}
		}
	}
}
