package server

import (
	"errors"
	"strings"
	"testing"

	"tunnel/internal/config"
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
