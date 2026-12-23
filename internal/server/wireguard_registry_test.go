package server

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/wireguard"
)

func TestRunFailsClosedWhenWireGuardRegistryUnavailable(t *testing.T) {
	cfg := config.DefaultServerConfig()
	cfg.WireGuardInterface = "wg0"
	store, err := config.NewStore("", func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{
		store:                store,
		wireguardRegistryErr: errors.New("corrupt WireGuard state"),
	}
	err = srv.Run()
	if err == nil || !strings.Contains(err.Error(), "corrupt WireGuard state") {
		t.Fatalf("Run() error = %v, want registry initialization error", err)
	}
}

type transientWireGuardBackend struct {
	captureWireGuardBackend
	failures int
}

func (b *transientWireGuardBackend) Sync(state wireguard.State) error {
	if b.failures > 0 {
		b.failures--
		return errors.New("transient sync error")
	}
	return b.captureWireGuardBackend.Sync(state)
}

func TestRevokeDisconnectsOnSyncFailureAndRetriesLatestState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg, err := wireguard.NewRegistry("", "10.252.0.0/24", "")
		if err != nil {
			t.Fatal(err)
		}
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		d, err := reg.CreateDevice("alice", "laptop", key.PublicKey().String())
		if err != nil {
			t.Fatal(err)
		}
		backend := &transientWireGuardBackend{}
		srv := &Server{
			wireguardRegistry: reg, wireguardBackend: backend,
			ctlHub: newControlHub(), closeCh: make(chan struct{}),
		}
		oldState := reg.Snapshot()
		if err := srv.syncWireGuard(oldState); err != nil {
			t.Fatal(err)
		}
		srv.startWireGuardStatsPoll()
		defer close(srv.closeCh)
		synctest.Wait()

		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		ctl := newControl(srv, "alice", server, &msg.Message{
			WireGuardDeviceID: d.ID, WireGuardPublicKey: d.PublicKey,
		}, true)
		if err := srv.registerControl(ctl, d.ID); err != nil {
			t.Fatal(err)
		}
		api := wireguard.NewAPIWithSync(reg, func(*http.Request) bool { return true }, srv.syncWireGuard)
		backend.failures = 2
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/wireguard/devices/"+d.ID, nil))
		if rec.Code != http.StatusServiceUnavailable || srv.ctlHub.Count() != 0 {
			t.Fatalf("revoke status=%d active control sessions=%d", rec.Code, srv.ctlHub.Count())
		}
		if err := srv.registerControl(ctl, d.ID); !errors.Is(err, wireguard.ErrRevoked) {
			t.Fatalf("stale login after revoke: %v", err)
		}
		time.Sleep(11 * time.Second)
		synctest.Wait()
		if backend.syncCalls != 2 || backend.state.Devices[d.ID].Enabled {
			t.Fatal("automatic retry failed to remove the revoked peer")
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if backend.syncCalls != 2 {
			t.Fatal("healthy backend should not be resynchronized every tick")
		}
		if err := srv.syncWireGuard(oldState); err != nil {
			t.Fatal(err)
		}
		if backend.state.Devices[d.ID].Enabled {
			t.Fatal("delayed snapshot restored a revoked peer")
		}
	})
}
