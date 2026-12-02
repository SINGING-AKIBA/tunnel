//go:build !windows

package wireguard

func protectKeyMaterial(data []byte) ([]byte, error) {
	return append([]byte(nil), data...), nil
}

func unprotectKeyMaterial(data []byte) ([]byte, bool, error) {
	return append([]byte(nil), data...), false, nil
}
