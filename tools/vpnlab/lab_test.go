package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
	"tunnel/internal/wireguard"
)

func TestIsolatedProfile(t *testing.T) {
	s := session{Control: 29503, Password: rand.Text()}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		if json.NewDecoder(r.Body).Decode(&req) != nil || req["pwd"] != s.Password {
			w.WriteHeader(401)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "test", Value: "yes", Path: "/"})
		io.WriteString(w, "{}")
	})
	code, err := wireguard.FormatEnrollmentCode(strings.Repeat("e", 64), strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("POST /api/wireguard/enrollments", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("test"); err != nil {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"code": code})
	})
	panel := httptest.NewServer(mux)
	defer panel.Close()
	s.Panel = panel.Listener.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()
	cfg, err := s.prepareDesktop(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WireGuardEnrollmentToken != code || cfg.Token != "" || cfg.WireGuardMode != "app-proxy" ||
		cfg.ServerAddr != loopback || cfg.ServerPort != s.Control || cfg.WireGuardInterface != "" ||
		cfg.WireGuardProxyPolicy != (config.ProxyPolicy{}) || cfg.WireGuardProxySOCKS5Addr == cfg.WireGuardProxyHTTPAddr || cfg.DashboardPwd == s.Password {
		t.Fatal("profile is not isolated")
	}
	if _, err = s.prepareDesktop(t.Context(), dir); err == nil {
		t.Fatal("overwrote existing client profile")
	}
}

func TestReverseSession(t *testing.T) {
	t.Run("udp", func(t *testing.T) { reverseSession(t, true) })
	t.Run("framing", func(t *testing.T) { reverseSession(t, false) })
}

func reverseSession(t *testing.T, direct bool) {
	relay := testRelay(t)
	if os.Getenv("TUNNEL_LAB_REAL_RELAY") == "1" {
		var err error
		relay, err = desktopRelay()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	lab, err := openLab(ctx, t.TempDir(), relay)
	if err != nil {
		t.Fatal(err)
	}
	defer lab.Close()
	svc, err := net.Listen("tcp4", local(0))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	go func() {
		c, err := svc.Accept()
		if err == nil {
			defer c.Close()
			c.Write([]byte("linux"))
		}
	}()
	wg, err := udpLoopback()
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	remote, err := lab.session.connectRunner(ctx, t.TempDir(), svc.Addr().(*net.TCPAddr).Port, svc.Addr().(*net.TCPAddr).Port, wg.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	c, err := net.DialTimeout("tcp4", local(lab.session.Control), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	b := make([]byte, 5)
	if _, err = io.ReadFull(c, b); err != nil || string(b) != "linux" {
		t.Fatal("Linux control unreachable", err)
	}

	// Two peers, actual UDP mapping, and two datagrams in both directions.
	win, err := udpLoopback()
	if err != nil {
		t.Fatal(err)
	}
	defer win.Close()
	ready := lab.startUDP()
	if direct {
		finished := make(chan error, 1)
		go func() { finished <- lab.session.connectUDP(ctx, wg.LocalAddr().(*net.UDPAddr).Port) }()
		select {
		case <-ready:
		case err := <-finished:
			t.Fatal("UDP introduction failed", err)
		case <-ctx.Done():
			for _, p := range lab.publisher.ProxyStatuses() {
				t.Logf("%s online=%v connections=%d sent=%d received=%d", p.Type, p.Online, p.Conns, p.TrafficOut, p.TrafficIn)
			}
			t.Fatal("missing UDP introduction")
		}
	}
	wg.SetDeadline(time.Now().Add(4 * time.Second))
	win.SetDeadline(time.Now().Add(4 * time.Second))
	for _, packet := range [][]byte{{1, 0, 0, 0, 12, 33}, bytes.Repeat([]byte{4, 0, 0, 0}, 364)} {
		if _, err = win.WriteToUDP(packet, lab.private.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, peer, err := wg.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(packet, buf[:n]) {
			t.Fatal("outbound datagram", err)
		}
		if _, err = wg.WriteToUDP(buf[:n], peer); err != nil {
			t.Fatal(err)
		}
		n, _, err = win.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(packet, buf[:n]) {
			t.Fatal("return datagram", err)
		}
	}
}

// Only the relay at the edge of this test knows the long-lived account.
func testRelay(t *testing.T) config.ClientConfig {
	t.Helper()
	dir := t.TempDir()
	srvCfg := config.DefaultServerConfig()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCfg.BindAddr = "127.0.0.1"
	srvCfg.BindPort = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	srvCfg.Token = rand.Text()
	srvCfg.ControlTLSCertPath = filepath.Join(dir, "cert")
	srvCfg.ControlTLSKeyPath = filepath.Join(dir, "key")
	srvCfg.WireGuardStatePath = filepath.Join(dir, "devices")
	srvCfg.LogLevel = "error"
	store, err := config.NewStore(filepath.Join(dir, "server.json"), func() config.ServerConfig { return srvCfg })
	if err != nil {
		t.Fatal(err)
	}
	r := server.New(store)
	done := make(chan error, 1)
	go func() { done <- r.Run() }()
	t.Cleanup(func() {
		r.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	cfg := config.DefaultClientConfig()
	cfg.ServerPort = srvCfg.BindPort
	cfg.WireGuardServerFingerprint = r.ControlTLSFingerprint()
	cfg.Token = srvCfg.Token
	cfg.WireGuardDeviceToken = rand.Text()
	cfg.DashboardPwd = rand.Text()
	cfg.Proxies = []*msg.ProxyConf{{Name: "private-existing-share", Type: "tcp", LocalPort: 9876}}
	return cfg
}

func TestIsolatedMappings(t *testing.T) {
	relay := testRelay(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	lab, err := openLab(ctx, dir, relay)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(lab.session)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{relay.Token, relay.WireGuardDeviceToken, relay.DashboardPwd, relay.WireGuardServerFingerprint, "private-existing-share"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("unrelated account information in CI handoff")
		}
	}
	if lab.session.TCP == 0 || lab.session.UDP == 0 {
		t.Fatal("missing TCP or UDP mapping")
	}
	lab.Close()
	for _, network := range []string{"tcp4", "udp4"} {
		deadline := time.Now().Add(3 * time.Second)
		for {
			var err error
			if network == "udp4" {
				l, e := net.ListenPacket(network, local(lab.session.UDP))
				if e == nil {
					l.Close()
					break
				}
				err = e
			} else {
				l, e := net.Listen(network, local(lab.session.TCP))
				if e == nil {
					l.Close()
					break
				}
				err = e
			}
			if time.Now().After(deadline) {
				t.Fatalf("mapping was not released: %v", err)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil || strings.Contains(string(b), relay.Token) {
			t.Fatal("unexpected relay credential on disk")
		}
	}
}
