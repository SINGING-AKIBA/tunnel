package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"tunnel/internal/config"
)

func TestEnsureDashboardCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, content, wantUser string
		wantChanged             bool
	}{
		{"partial", `{"dashboardPort":7401,"serverAddr":"vpn.test","token":"test-only"}`, "admin", true},
		{"missing user", `{"dashboardPwd":"preserve-me","wireguardMode":"global"}`, "admin", true},
		{"blank user", `{"dashboardUser":" \t　","dashboardPwd":"preserve-me"}`, "admin", true},
		{"missing password", `{"dashboardUser":"operator"}`, "operator", true},
		{"existing", `{"dashboardUser":"operator","dashboardPwd":"preserve-me"}`, "operator", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "client.json")
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			store, err := config.NewStore(path, config.DefaultClientConfig)
			if err != nil {
				t.Fatal(err)
			}
			got, want := store.Get(), store.Get()
			changed, err := ensureDashboardCredentials(&got)
			if err != nil {
				t.Fatal(err)
			}
			if changed != tc.wantChanged || got.DashboardUser != tc.wantUser || got.DashboardPwd == "" {
				t.Fatalf("changed=%t user=%q password present=%t", changed, got.DashboardUser, got.DashboardPwd != "")
			}
			want.DashboardUser = tc.wantUser
			if want.DashboardPwd == "" {
				want.DashboardPwd = got.DashboardPwd
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatal("existing credentials or unrelated configuration changed")
			}
			if changed, err := ensureDashboardCredentials(&got); err != nil || changed || !reflect.DeepEqual(got, want) {
				t.Fatal("a second startup changed existing credentials")
			}
		})
	}
}
