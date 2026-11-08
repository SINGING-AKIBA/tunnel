//go:build windows || darwin

package wireguard

func NewClientBackend(interfaceName string) (ClientBackend, error) {
	return NewNativeClientBackend(interfaceName)
}
