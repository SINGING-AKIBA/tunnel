package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDesktopElevationRequiresLocalSessionAndConsent(t *testing.T) {
	d := NewDashboard(newClientForLifecycleTest(t))
	if d.canElevate() {
		t.Fatal("elevation enabled without desktop entry point")
	}
	d.sessions["test"] = time.Now().Add(time.Minute)
	attempts := 0
	d.EnableElevation(func() error {
		attempts++
		return errors.New("canceled")
	})
	const origin = "http://127.0.0.1:7400"
	for _, tc := range []struct {
		method, remote, origin string
		auth, busy             bool
		code, attempts         int
	}{
		{"POST", "127.0.0.1:1", origin, false, false, 401, 0},
		{"GET", "127.0.0.1:1", origin, true, false, 405, 0},
		{"POST", "192.0.2.1:1", origin, true, false, 403, 0},
		{"POST", "127.0.0.1:1", "", true, false, 403, 0},
		{"POST", "127.0.0.1:1", "http://example.com", true, false, 403, 0},
		{"POST", "127.0.0.1:1", origin, true, true, 409, 0},
		{"POST", "127.0.0.1:1", origin, true, false, 409, 1},
		{"POST", "[::1]:1", origin, true, false, 409, 2},
	} {
		req := httptest.NewRequest(tc.method, origin+"/api/wireguard/elevate", nil)
		req.RemoteAddr = tc.remote
		req.Header.Set("Origin", tc.origin)
		if tc.auth {
			req.AddCookie(&http.Cookie{Name: "tunnel_cli_sess", Value: "test"})
		}
		w := httptest.NewRecorder()
		if tc.busy {
			d.elevateMu.Lock()
		}
		d.Handler().ServeHTTP(w, req)
		if tc.busy {
			d.elevateMu.Unlock()
		}
		if w.Code != tc.code || attempts != tc.attempts {
			t.Fatalf("%+v: code %d, attempts %d", tc, w.Code, attempts)
		}
	}
}
