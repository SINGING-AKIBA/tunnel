package wireguard

import (
	"errors"
	"time"
)

var ErrBackendUnavailable = errors.New("wireguard backend unavailable")

// Backend 将控制面设备状态同步到真实 WireGuard 接口。
// 同步操作按完整快照替换活跃 peer，避免撤销设备残留。
// 实现必须保证禁用或撤销的设备不会继续保留为活跃 peer。
type Backend interface {
	Sync(State) error
	Close() error
}

// BackendConfig 描述服务端 WireGuard 接口。
// PrivateKeyPath 指向权限为 0600 的服务端私钥文件；私钥不会进入控制面状态或 API。
type BackendConfig struct {
	InterfaceName  string
	PrivateKeyPath string
	ListenPort     int
	Addresses      []string
}


type PeerStats struct {
	PublicKey     string
	LastHandshake time.Time
	ReceiveBytes  uint64
	TransmitBytes uint64
}

type StatsBackend interface {
	PeerStats() ([]PeerStats, error)
}
