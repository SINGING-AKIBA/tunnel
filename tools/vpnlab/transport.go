package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
)

// Only the runner dials across the relay. The desktop broker binds both
// reverse TCP ports to 127.0.0.1, never to the public relay interface.
func (s session) connectRunner(ctx context.Context, dir string, control, panel, wg int) (*client.Client, error) {
	cfg := config.ClientConfig{ServerAddr: s.Host, ServerPort: s.TCP, Token: s.Token, WireGuardServerFingerprint: s.Pin}
	return startClient(ctx, dir, cfg, mapping("vpn-control", "tcp", control, s.Control), mapping("vpn-panel", "tcp", panel, s.Panel), mapping("vpn-framed", "udp", wg, s.Framed))
}

// UDP mappings are per visitor. The runner introduces its return path and
// refreshes it after NAT changes. Probes carry no registration credentials.
// WireGuard itself authenticates all payloads. Neither end accepts a target
// address from a packet, and both desktop sockets are loopback-only.
func (l *lab) startUDP() <-chan struct{} {
	ready := make(chan struct{})
	probe := []byte("tunnel-lab:" + l.session.Probe)
	ack := []byte("tunnel-ack:" + l.session.Probe)
	framed := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: l.session.Framed}
	var last atomic.Int64
	var visitor, desktop atomic.Pointer[net.UDPAddr]
	pump := func(src, dst *net.UDPConn, from, to *atomic.Pointer[net.UDPAddr], outer bool) {
		buf := make([]byte, 65536)
		for {
			n, addr, err := src.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if outer && bytes.Equal(buf[:n], probe) {
				_, _ = src.WriteToUDP(probe, addr)
				continue
			}
			if outer && bytes.Equal(buf[:n], ack) {
				if from.Swap(addr) == nil {
					close(ready)
				}
				last.Store(time.Now().Unix())
				continue
			}
			if n < 4 || buf[0] < 1 || buf[0] > 4 || buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
				continue
			}
			if !outer {
				from.Store(addr)
			}
			peer, target := from.Load(), to.Load()
			// The relay may allow TCP but filter inbound UDP. Use the
			// project's datagram framing over the authenticated TCP path
			// until a real round trip proves the UDP mapping is usable.
			if time.Now().Unix()-last.Load() > 15 {
				if outer {
					peer = framed
				} else {
					target = framed
				}
			}
			if peer != nil && target != nil && peer.Port == addr.Port && peer.IP.Equal(addr.IP) {
				_, _ = dst.WriteToUDP(buf[:n], target)
			}
		}
	}
	go pump(l.public, l.private, &visitor, &desktop, true)
	go pump(l.private, l.public, &desktop, &visitor, false)
	return ready
}

// The fixed Linux destination is the test WireGuard socket.
func (s session) connectUDP(ctx context.Context, port int) error {
	d := net.Dialer{Timeout: 10 * time.Second}
	outer, err := d.DialContext(ctx, "udp", net.JoinHostPort(s.Host, strconv.Itoa(s.UDP)))
	if err != nil {
		return errors.New("UDP relay unavailable")
	}
	defer outer.Close()
	inner, err := d.DialContext(ctx, "udp4", local(port))
	if err != nil {
		return errors.New("WireGuard test socket unavailable")
	}
	defer inner.Close()
	probe := []byte("tunnel-lab:" + s.Probe)
	failures := make(chan error, 2)
	ack := make(chan struct{}, 1)
	pump := func(src, dst net.Conn, external bool) {
		buf := make([]byte, 65536)
		for {
			n, err := src.Read(buf)
			if err != nil {
				failures <- errors.New("UDP link closed")
				return
			}
			if external && bytes.Equal(buf[:n], probe) {
				select {
				case ack <- struct{}{}:
				default:
				}
				continue
			}
			if _, err = dst.Write(buf[:n]); err != nil {
				failures <- errors.New("UDP write failed")
				return
			}
		}
	}
	go pump(outer, inner, true)
	go pump(inner, outer, false)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	timeout := time.NewTimer(60 * time.Second)
	defer timeout.Stop()
	_, _ = outer.Write(probe)
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failures:
			return err
		case <-ticker.C:
			_, _ = outer.Write(probe)
		case <-ack:
			_, _ = outer.Write([]byte("tunnel-ack:" + s.Probe))
			timeout.Reset(60 * time.Second)
		case <-timeout.C:
			return errors.New("desktop UDP return path unavailable")
		}
	}
}
