package server

import (
	"net"
	"testing"

	"tunnel/internal/msg"
	"tunnel/internal/wireguard"
)

func TestSyncWireGuardDisconnectsDisabledDeviceControlSession(t *testing.T) {
	hub := newControlHub()
	srv := &Server{
		ctlHub:           hub,
		portUsed:         make(map[portKey]string),
		wireguardBackend: &captureWireGuardBackend{},
	}
	previous := wireguard.State{
		Devices: map[string]wireguard.Device{
			"alice-laptop": {ID: "alice-laptop", UserID: "alice", PublicKey: "old-public-key", Enabled: true},
		},
	}
	srv.wireguardLastState = previous
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	control := newControl(srv, "device-session", serverConn, &msg.Message{
		Hostname: "alice-laptop", WireGuardDeviceID: "alice-laptop",
	}, true)
	if err := hub.Register(control); err != nil {
		t.Fatal(err)
	}

	current := wireguard.State{
		Devices: map[string]wireguard.Device{
			"alice-laptop": {ID: "alice-laptop", UserID: "alice", PublicKey: "old-public-key", Enabled: false},
		},
	}
	if err := srv.syncWireGuard(current); err != nil {
		t.Fatal(err)
	}
	select {
	case <-control.closed:
	default:
		t.Fatal("disabled device control session was not closed")
	}
	if hub.Count() != 0 {
		t.Fatalf("disabled device control session remains registered: %d", hub.Count())
	}
}
