package wireguard

import "testing"

func TestBackendConfigRequiresInterface(t *testing.T) {
	if _, err := NewBackend(BackendConfig{}); err == nil {
		t.Fatal("expected missing interface to disable backend")
	}
}
