//go:build linux

package wireguard

func NewGlobalNetworkBackend(interfaceName, endpoint, resolverPath string) (NetworkBackend, error) {
	return NewLinuxGlobalBackend(interfaceName, endpoint, resolverPath)
}
