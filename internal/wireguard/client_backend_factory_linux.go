//go:build linux

package wireguard

func NewClientBackend(interfaceName string) (ClientBackend, error) {
	return NewLinuxClientBackend(interfaceName)
}
