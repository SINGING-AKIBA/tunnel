package client

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type probeTransport func(*http.Request) (*http.Response, error)

func (f probeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestTunnelHTTPS(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
		err    error
		ok     bool
		want   string
	}{
		{"download", 200, "html", nil, true, "成功"},
		{"redirect", 302, "", nil, true, "成功"},
		{"empty", 200, "", nil, false, "网页内容"},
		{"rejected", 403, "denied", nil, false, "异常状态"},
		{"dns", 0, "", &net.DNSError{Err: "secret"}, false, "DNS"},
		{"timeout", 0, "", context.DeadlineExceeded, false, "TCP 443"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			ok, msg := checkTunnelHTTPS(t.Context(), probeTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != "GET" || req.URL.String() != "https://www.microsoft.com/" || len(req.Header) != 0 {
					t.Fatal("unexpected external request")
				}
				if tt.err != nil {
					return nil, tt.err
				}
				return &http.Response{StatusCode: tt.status, Header: http.Header{"Location": {"https://other.example.test"}}, Body: io.NopCloser(strings.NewReader(tt.body))}, nil
			}))
			if calls != 1 || ok != tt.ok || !strings.Contains(msg, tt.want) || strings.Contains(msg, "secret") {
				t.Fatalf("calls=%d ok=%t result=%q", calls, ok, msg)
			}
		})
	}
}

func TestWireGuardCheckRequiresActiveSession(t *testing.T) {
	d := NewDashboard(newClientForLifecycleTest(t))
	for _, tt := range []struct {
		method, origin string
		want           int
	}{
		{"POST", "", 401},
		{"GET", "http://127.0.0.1:7400", 405},
		{"POST", "http://127.0.0.1:7500", 403},
		{"POST", "http://127.0.0.1:7400", 409},
	} {
		req := httptest.NewRequest(tt.method, "http://127.0.0.1:7400/api/wireguard/check", nil)
		rec := httptest.NewRecorder()
		if tt.origin == "" {
			d.Handler().ServeHTTP(rec, req)
		} else {
			req.Header.Set("Origin", tt.origin)
			d.handleWireGuardCheck(rec, req)
		}
		if rec.Code != tt.want {
			t.Errorf("status=%d want %d", rec.Code, tt.want)
		}
	}
}
