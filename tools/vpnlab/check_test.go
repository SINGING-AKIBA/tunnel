package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestCheckUsesOnlyTestProxy(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	target := make(chan string, 1)
	testProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case target <- r.Method + " " + r.Host:
		default:
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer testProxy.Close()
	localURL, _ := url.Parse(testProxy.URL)
	if checkWeb(ctx, "http", localURL.Host) == nil {
		t.Fatal("failed CONNECT counted as a valid page")
	}
	select {
	case got := <-target:
		if got != "CONNECT example.com:443" {
			t.Fatal(got)
		}
	case <-ctx.Done():
		t.Fatal("proxy not used")
	}
	for _, invalid := range []string{"", "host", "192.0.2.10:3333", "127.0.0.1:0", "127.0.0.1:80/path"} {
		if err := checkWeb(ctx, "http", invalid); err != errProxyAddress {
			t.Fatal("accepted a non-lab address")
		}
	}
}
