package wireguard

import (
	"fmt"
	"os"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// PublicKeyFromPrivateKeyFile derives a server public key without exposing the private key.
func PublicKeyFromPrivateKeyFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read wireguard private key: %w", err)
	}
	key, err := wgtypes.ParseKey(strings.TrimSpace(string(data)))
	if err != nil {
		return "", fmt.Errorf("parse wireguard private key: %w", err)
	}
	return key.PublicKey().String(), nil
}
