package reality

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
	"time"
)

func TestConfigValidate(t *testing.T) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [8]byte
	shortID[0] = 1
	config := Config{
		PrivateKey:       privateKey,
		ServerNames:      map[string]struct{}{"www.example.com": {}},
		ShortIDs:         map[[8]byte]struct{}{shortID: {}},
		MaxTimeDiff:      2 * time.Minute,
		FallbackTarget:   "127.0.0.1:8443",
		HandshakeTimeout: 10 * time.Second,
		FallbackTimeout:  time.Minute,
	}
	if err := config.Validate(); err != nil {
		t.Fatalf("有效 REALITY 配置被拒绝: %v", err)
	}
}

func TestConfigValidateRejectsUnsafeOrIncompleteValues(t *testing.T) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [8]byte
	shortID[0] = 1
	base := Config{
		PrivateKey:     privateKey,
		ServerNames:    map[string]struct{}{"www.example.com": {}},
		ShortIDs:       map[[8]byte]struct{}{shortID: {}},
		FallbackTarget: "127.0.0.1:8443",
	}

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "missing fallback target", mutate: func(c *Config) { c.FallbackTarget = "" }},
		{name: "invalid fallback port", mutate: func(c *Config) { c.FallbackTarget = "example.com:70000" }},
		{name: "missing SNI", mutate: func(c *Config) { c.ServerNames = nil }},
		{name: "missing short IDs", mutate: func(c *Config) { c.ShortIDs = nil }},
		{name: "negative time window", mutate: func(c *Config) { c.MaxTimeDiff = -time.Second }},
		{name: "negative handshake timeout", mutate: func(c *Config) { c.HandshakeTimeout = -time.Second }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := base
			test.mutate(&config)
			if err := config.Validate(); err == nil {
				t.Fatal("无效 REALITY 配置必须被拒绝")
			}
		})
	}
}
