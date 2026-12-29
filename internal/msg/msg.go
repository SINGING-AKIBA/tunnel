// Package msg 定义客户端与服务端之间的控制消息协议。
//
// 传输封帧：每条消息为 [4 字节大端长度][JSON 负载]。
// 工作连接（用于承载真实业务流量）在发送 NewWorkConn 之后即转为裸字节流透传。
package msg

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
)

// 消息类型常量。
const (
	TypeLogin        = "login"
	TypeLoginResp    = "loginResp"
	TypeNewProxy     = "newProxy"
	TypeNewProxyResp = "newProxyResp"
	TypeCloseProxy   = "closeProxy"
	TypeReqWorkConn  = "reqWorkConn"
	TypeNewWorkConn  = "newWorkConn"
	TypePing         = "ping"
	TypePong         = "pong"
	TypeCloseClient  = "closeClient"
	TypeLog          = "log"
	TypeMCPConfig    = "mcpConfig"
	TypeMCPGrant     = "mcpGrant"
	TypeMCPReady     = "mcpReady"
	TypeMCPRevoke    = "mcpRevoke"
	TypeMCPQuery     = "mcpQuery"
	TypeMCPResult    = "mcpResult"
)

const (
	MCPDiagnosticsVersion = 2
	MCPMaintenanceVersion = 3
	MCPToolVersion        = MCPMaintenanceVersion
)

// MCPPolicy 在发起授权和服务端确认时原样传递。空值兼容原有的一小时只读授权。
type MCPPolicy struct {
	Duration         string `json:"duration,omitempty"`
	DisplayName      string `json:"displayName,omitempty"`
	AllowDNSRequest  bool   `json:"allowDNSRequest,omitempty"`
	AllowMaintenance bool   `json:"allowMaintenance,omitempty"`
}

// MaintenanceItem 只在回执中使用。任务由客户端本机创建，远端只可选已有编号。
type MaintenanceItem struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Grant 是凭据的摘要，不传递明文凭据。
type MCP struct {
	MCPPolicy
	ToolVersion int               `json:"toolVersion,omitempty"`
	Grant       string            `json:"grant"`
	RequestID   string            `json:"requestId,omitempty"`
	Task        string            `json:"task,omitempty"`
	TaskIDs     []string          `json:"taskIds,omitempty"`
	Maintenance []MaintenanceItem `json:"maintenance,omitempty"`
	Output      string            `json:"output,omitempty"`
	Truncated   bool              `json:"truncated,omitempty"`
}

const (
	ErrorCodeMCPGrantInUse           = "mcp_grant_in_use"
	ErrorCodeWireGuardServerNotReady = "wireguard_server_not_ready"
	ErrorCodeWireGuardRateLimited    = "wireguard_rate_limited"
)

// 通用错误，便于上层判断。
var (
	ErrMsgTooLarge = errors.New("message too large")
	ErrClosed      = errors.New("connection closed")
)

// maxMsgLen 限制单条控制消息大小，防止异常客户端撑爆内存。
const maxMsgLen = 4 << 20 // 4 MiB

// MaxDatagramPayload 是本隧道 UDP over TCP 封帧允许的最大 UDP 负载。
// 采用 65507 字节以兼容标准 IPv4 UDP 最大负载；IPv6 jumbogram 不在支持范围内。
const MaxDatagramPayload = 65507

// WriteDatagram 将一个 UDP 数据报写成 [2 字节大端长度][负载]。
// 长度为 0 的 UDP 数据报合法，必须保留其边界。
func WriteDatagram(w io.Writer, payload []byte) error {
	if len(payload) > MaxDatagramPayload {
		return fmt.Errorf("UDP 数据报过大: %d > %d", len(payload), MaxDatagramPayload)
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(payload)))
	if err := writeFull(w, header[:]); err != nil {
		return err
	}
	return writeFull(w, payload)
}

// ReadDatagram 读取一个完整 UDP 数据报帧。TCP 拆包/粘包不会改变数据报边界。
func ReadDatagram(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	if length > MaxDatagramPayload {
		return nil, fmt.Errorf("UDP 数据报长度非法: %d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// Message 是所有控制消息的统一信封。
// Type 指明消息种类，其余字段按需用 JSON 承载。
type Message struct {
	Type string `json:"type"`

	// Login
	Token     string `json:"token,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	OS        string `json:"os,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Version   string `json:"version,omitempty"`
	Timestamp int64  `json:"timestamp,omitempty"`
	// InstanceID 客户端进程级唯一标识。
	// 服务端用它区分「同一客户端重连」与「同主机上的不同客户端」，
	// 避免后者被误判为重复登录而互相踢除。
	InstanceID string `json:"instanceId,omitempty"`
	// WireGuardEnrollmentToken 是一次性设备注册邀请码；只在首次自动注册时使用。
	WireGuardEnrollmentToken string `json:"wireguardEnrollmentToken,omitempty"`
	WireGuardDeviceToken     string `json:"wireguardDeviceToken,omitempty"`
	WireGuardUserID          string `json:"wireguardUserId,omitempty"`
	WireGuardDeviceID        string `json:"wireguardDeviceId,omitempty"`
	WireGuardPublicKey       string `json:"wireguardPublicKey,omitempty"`

	// LoginResp
	RunID  string `json:"runId,omitempty"`
	Server string `json:"server,omitempty"`
	MCPURL string `json:"mcpURL,omitempty"`
	MCP    *MCP   `json:"mcp,omitempty"`

	// WireGuard 自动注册响应；私钥永远不通过控制连接返回。
	WireGuardServerKey        string   `json:"wireguardServerKey,omitempty"`
	WireGuardEndpoint         string   `json:"wireguardEndpoint,omitempty"`
	WireGuardAllowedIPs       []string `json:"wireguardAllowedIps,omitempty"`
	WireGuardAddress4         string   `json:"wireguardAddress4,omitempty"`
	WireGuardAddress6         string   `json:"wireguardAddress6,omitempty"`
	WireGuardKeepaliveSeconds int      `json:"wireguardKeepaliveSeconds,omitempty"`
	WireGuardOnly             bool     `json:"wireguardOnly,omitempty"`
	WireGuardApprovalPending  bool     `json:"wireguardApprovalPending,omitempty"`

	// Proxy 配置
	Proxies       []*ProxyConf `json:"proxies,omitempty"`
	ProxyChangeID string       `json:"proxyChangeId,omitempty"`

	// NewProxyResp / 通用
	RemoteAddr string `json:"remoteAddr,omitempty"`
	ProxyName  string `json:"proxyName,omitempty"`
	Error      string `json:"error,omitempty"`
	ErrorCode  string `json:"errorCode,omitempty"`

	// Log
	Content string `json:"content,omitempty"`
	Level   string `json:"level,omitempty"`
}

// ProxyConf 描述一条端口映射（隧道）。
type ProxyConf struct {
	AppProtocol      string `json:"appProtocol,omitempty"` // 应用协议模板标识；用于面板预设和管理侧关联，不参与应用层协议协商
	Group            string `json:"group,omitempty"`       // 关联隧道组，例如 FTP 控制连接与被动数据端口
	PassivePortStart int    `json:"passivePortStart,omitempty"`
	PassivePortEnd   int    `json:"passivePortEnd,omitempty"`
	Name             string `json:"name"`
	Type             string `json:"type"`                     // tcp / udp / http / https
	LocalIP          string `json:"localIp"`                  // 内网目标地址，默认 127.0.0.1
	LocalPort        int    `json:"localPort"`                // 内网目标端口
	RemotePort       int    `json:"remotePort"`               // 服务端对外端口，0 表示自动分配
	CustomDomain     string `json:"customDomain,omitempty"`   // http(s) 类型：绑定域名
	SubDomain        string `json:"subDomain,omitempty"`      // http(s) 类型：子域名前缀
	Locations        string `json:"locations,omitempty"`      // 预留：URL 路由
	Encryption       bool   `json:"encryption,omitempty"`     // 预留：工作流加密
	Compression      bool   `json:"compression,omitempty"`    // 预留：工作流压缩
	BandwidthLimit   string `json:"bandwidthLimit,omitempty"` // 预留：带宽限制，如 "1MB"
	Enabled          bool   `json:"enabled"`
}

// ReadMsgLimit 读取一条消息，但把声明长度上限压到 limit。
// 用于鉴权前的首包：连接此时还未认证，按 maxMsgLen（4 MiB）预分配，
// 几十条只发长度头不发数据的连接就能把内存吃光。
func ReadMsgLimit(conn net.Conn, m *Message, limit uint32) error {
	if limit == 0 || limit > maxMsgLen {
		limit = maxMsgLen
	}
	return readMsgInto(conn, m, limit)
}

// ReadMsgInto 从连接读取一条完整消息并解析到 m。
func ReadMsgInto(conn net.Conn, m *Message) error {
	return readMsgInto(conn, m, maxMsgLen)
}

func readMsgInto(conn net.Conn, m *Message, maxLen uint32) error {
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		if errors.Is(err, io.EOF) {
			return ErrClosed
		}
		return err
	}
	length := binary.BigEndian.Uint32(buf)
	if length == 0 {
		return errors.New("empty message length")
	}
	if length > maxLen {
		return ErrMsgTooLarge
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		if errors.Is(err, io.EOF) {
			return ErrClosed
		}
		return err
	}
	return json.Unmarshal(payload, m)
}

// ReadMsg 读取并返回一条新消息。
func ReadMsg(conn net.Conn) (*Message, error) {
	m := &Message{}
	if err := ReadMsgInto(conn, m); err != nil {
		return nil, err
	}
	return m, nil
}

// WriteMsg 把消息编码后写入连接。
func WriteMsg(conn net.Conn, m any) error {
	payload, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal message: %w", err)
	}
	if len(payload) > maxMsgLen {
		return ErrMsgTooLarge
	}
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload)))
	copy(buf[4:], payload)
	_, err = conn.Write(buf)
	return err
}
