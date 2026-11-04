package client

import (
	"fmt"
	"strings"

	"tunnel/internal/msg"
)

const maxFTPPassivePorts = 128

// buildFTPProxies 为 FTP/FTPS 控制连接和被动数据连接生成同端口 TCP 映射。
// FTP 服务端必须配置相同的被动端口范围，并配置公网 PASV 地址；Tunnel 不解析 FTP/TLS 内容。
func buildFTPProxies(name, localIP string, controlPort, passiveStart, passiveEnd int, enabled bool) ([]*msg.ProxyConf, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 48 {
		return nil, fmt.Errorf("FTP 隧道名称长度必须为 1-48 个字符")
	}
	if localIP == "" {
		localIP = "127.0.0.1"
	}
	if controlPort < 1 || controlPort > 65535 {
		return nil, fmt.Errorf("FTP 控制端口必须在 1-65535")
	}
	if passiveStart < 1024 || passiveEnd > 65535 || passiveEnd < passiveStart {
		return nil, fmt.Errorf("FTP 被动端口范围必须在 1024-65535 且起始端口不大于结束端口")
	}
	if controlPort >= passiveStart && controlPort <= passiveEnd {
		return nil, fmt.Errorf("FTP 控制端口不能落在被动端口范围内")
	}
	if passiveEnd-passiveStart+1 > maxFTPPassivePorts {
		return nil, fmt.Errorf("FTP 被动端口范围最多允许 %d 个端口", maxFTPPassivePorts)
	}

	proxies := make([]*msg.ProxyConf, 0, passiveEnd-passiveStart+2)
	proxies = append(proxies, &msg.ProxyConf{
		Name: name, Group: name, AppProtocol: "ftp-control",
		Type: "tcp", LocalIP: localIP, LocalPort: controlPort,
		RemotePort: controlPort, PassivePortStart: passiveStart,
		PassivePortEnd: passiveEnd, Enabled: enabled,
	})
	for port := passiveStart; port <= passiveEnd; port++ {
		proxies = append(proxies, &msg.ProxyConf{
			Name:  fmt.Sprintf("%s-pasv-%d", name, port),
			Group: name, AppProtocol: "ftp-passive",
			Type: "tcp", LocalIP: localIP, LocalPort: port,
			RemotePort: port, Enabled: enabled,
		})
	}
	return proxies, nil
}
