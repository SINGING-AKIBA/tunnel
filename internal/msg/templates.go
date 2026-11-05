package msg

// ProxyTemplate 描述常见应用服务的预设端口；底层仍由 Type 指定 TCP/UDP 传输。
type ProxyTemplate struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Port        int    `json:"port"`
	Description string `json:"description"`
}

// ProxyTemplates 返回客户端面板可用的应用协议模板。
func ProxyTemplates() []ProxyTemplate {
	return []ProxyTemplate{
		{ID: "ssh", Name: "SSH / SFTP", Type: "tcp", Port: 22, Description: "SSH 远程终端与 SFTP 文件传输，共用 TCP 22"},
		{ID: "ftp-control", Name: "FTP / FTPS 被动模式", Type: "tcp", Port: 21, Description: "控制连接与被动数据端口组；FTP 服务端需配置 PASV 地址和范围，主动模式不支持"},
		{ID: "mysql", Name: "MySQL", Type: "tcp", Port: 3306, Description: "MySQL 数据库"},
		{ID: "postgresql", Name: "PostgreSQL", Type: "tcp", Port: 5432, Description: "PostgreSQL 数据库"},
		{ID: "redis", Name: "Redis", Type: "tcp", Port: 6379, Description: "Redis 服务"},
		{ID: "mongodb", Name: "MongoDB", Type: "tcp", Port: 27017, Description: "MongoDB 数据库"},
		{ID: "rdp", Name: "RDP", Type: "tcp", Port: 3389, Description: "Windows 远程桌面 TCP 连接"},
		{ID: "vnc", Name: "VNC", Type: "tcp", Port: 5900, Description: "VNC 远程桌面"},
		{ID: "smtp-relay", Name: "SMTP Relay", Type: "tcp", Port: 25, Description: "SMTP 服务器到服务器邮件传输"},
		{ID: "smtp", Name: "SMTP Submission", Type: "tcp", Port: 587, Description: "客户端邮件提交服务"},
		{ID: "imap", Name: "IMAP", Type: "tcp", Port: 143, Description: "IMAP 邮件访问；加密连接可使用 STARTTLS"},
		{ID: "imaps", Name: "IMAPS", Type: "tcp", Port: 993, Description: "TLS 加密 IMAP 邮件访问"},
		{ID: "mqtt", Name: "MQTT", Type: "tcp", Port: 1883, Description: "MQTT 消息代理"},
		{ID: "mqtt-tls", Name: "MQTT TLS", Type: "tcp", Port: 8883, Description: "TLS 加密 MQTT 消息代理"},
		{ID: "minecraft-java", Name: "Minecraft Java", Type: "tcp", Port: 25565, Description: "Minecraft Java Edition"},
		{ID: "vless-reality-tcp", Name: "V2RayN · VLESS + REALITY (TCP)", Type: "tcp", Port: 443, Description: "Xray / sing-box VLESS TCP 入站；REALITY 由代理服务端处理，Tunnel 仅透明转发 TCP 字节流"},
		{ID: "vmess-tcp", Name: "V2RayN · VMess (TCP)", Type: "tcp", Port: 10086, Description: "VMess TCP 入站；协议与加密由代理服务端处理，Tunnel 仅透明转发 TCP 字节流"},
		{ID: "trojan-tcp", Name: "V2RayN · Trojan (TCP/TLS)", Type: "tcp", Port: 443, Description: "Trojan TCP/TLS 入站；TLS 由代理服务端处理，Tunnel 不终止或修改 TLS"},
		{ID: "shadowsocks-tcp", Name: "V2RayN · Shadowsocks (TCP)", Type: "tcp", Port: 8388, Description: "Shadowsocks TCP 入站；此模板只映射 TCP，UDP 需单独配置并验证"},
		{ID: "socks5-tcp", Name: "代理入口 · SOCKS5 (TCP)", Type: "tcp", Port: 1080, Description: "SOCKS5 服务端 TCP 入口；Tunnel 只透传 TCP，不解析认证或代理请求"},
		{ID: "http-proxy-tcp", Name: "代理入口 · HTTP Proxy (TCP)", Type: "tcp", Port: 8080, Description: "HTTP 正向代理 TCP 入口；Tunnel 只透传，不解析代理请求或处理认证"},
		{ID: "dns-udp", Name: "DNS UDP", Type: "udp", Port: 53, Description: "DNS UDP 查询；TCP 53 需另建 TCP 隧道"},
		{ID: "ntp", Name: "NTP", Type: "udp", Port: 123, Description: "Network Time Protocol"},
		{ID: "syslog-udp", Name: "Syslog UDP", Type: "udp", Port: 514, Description: "Syslog UDP；TCP Syslog 需使用 TCP 隧道"},
		{ID: "wireguard", Name: "WireGuard", Type: "udp", Port: 51820, Description: "WireGuard VPN 默认 UDP 端口"},
	}
}
