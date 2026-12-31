package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/msg"
)

func TestRotateControlPin(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{
		{"valid", 200}, {"publisher", 200}, {"mismatch", 400}, {"invalid", 400}, {"unconfirmed", 400},
		{"stale", 409}, {"endpoint", 409}, {"device", 409}, {"pending", 409},
		{"remote", 403}, {"cross-origin", 403}, {"unauthenticated", 401}, {"get", 405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, pin, cleanup := startPinnedControlTLSServer(t)
			defer cleanup()
			c := newClientForLifecycleTest(t)
			defer c.Close()
			if err := c.store.Update(func(cfg *config.ClientConfig) {
				cfg.ServerAddr, cfg.ServerPort = "127.0.0.1", port
				cfg.WireGuardServerFingerprint = strings.Repeat("a", 64)
				cfg.WireGuardDeviceID = "office"
				cfg.WireGuardDeviceToken = "secret-device"
				cfg.Token = "secret-publisher"
				if tc.name == "publisher" {
					cfg.WireGuardDeviceID = ""
					cfg.WireGuardDeviceToken = ""
				}
				cfg.Proxies = []*msg.ProxyConf{{Name: "mapping", RemotePort: 10002}}
				if tc.name == "pending" {
					cfg.WireGuardEnrollmentToken = "secret-pending"
				}
			}); err != nil {
				t.Fatal(err)
			}
			before := c.Config()
			d := NewDashboard(c)
			d.sessions["session"] = time.Now().Add(time.Minute)
			body := map[string]any{
				"serverAddr": before.ServerAddr, "serverPort": port, "deviceId": before.WireGuardDeviceID,
				"oldPin": before.WireGuardServerFingerprint, "newPin": strings.ToUpper(pin), "confirmed": true,
			}
			switch tc.name {
			case "mismatch":
				body["newPin"] = strings.Repeat("b", 64)
			case "invalid":
				body["newPin"] = ""
			case "unconfirmed":
				body["confirmed"] = false
			case "stale":
				body["oldPin"] = strings.Repeat("c", 64)
			case "endpoint":
				body["serverPort"] = port + 1
			case "device":
				body["deviceId"] = "other"
			}
			data, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7400/api/control/rotate-pin", strings.NewReader(string(data)))
			req.RemoteAddr = "127.0.0.1:40001"
			req.Header.Set("Origin", "http://127.0.0.1:7400")
			if tc.name != "unauthenticated" {
				req.AddCookie(&http.Cookie{Name: "tunnel_cli_sess", Value: "session"})
			}
			switch tc.name {
			case "remote":
				req.RemoteAddr = "192.0.2.1:40001"
			case "cross-origin":
				req.Header.Set("Origin", "https://bad.example")
			case "get":
				req.Method = http.MethodGet
			}
			rec := httptest.NewRecorder()
			d.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.want || strings.Contains(rec.Body.String(), "secret-") {
				t.Fatalf("unexpected response status %d, want %d", rec.Code, tc.want)
			}
			if tc.want == 200 {
				before.WireGuardServerFingerprint = pin
			}
			if !reflect.DeepEqual(c.Config(), before) || (len(c.reloadCh) != 0) != (tc.want == 200) {
				t.Fatal("unexpected configuration or reconnect after pin rotation")
			}
		})
	}
}
