package wireguard

import "testing"

func TestAppProxyRequiresListenAddress(t *testing.T) {
	if _, err := NewAppProxy(AppProxyConfig{InterfaceName: "wg0"}); err == nil {
		t.Fatal("expected missing listener rejection")
	}
}

func TestInterfaceDialContextRejectsEmptyInterface(t *testing.T) {
	if _, err := NewInterfaceDialContext(""); err == nil {
		t.Fatal("expected empty interface rejection")
	}
}
