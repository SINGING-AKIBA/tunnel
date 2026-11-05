package reality

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	tlsRecordHeaderSize                  = 5
	maxTLSRecordPayload                  = 18 << 10
	maxClientHelloMessageSize            = 64 << 10
	maxClientHelloWireSize               = 96 << 10
	tlsRecordTypeHandshake        byte   = 22
	tlsHandshakeTypeClientHello   byte   = 1
	tlsExtensionServerName        uint16 = 0
	tlsExtensionSupportedVersions uint16 = 43
	tlsExtensionKeyShare          uint16 = 51
	tlsVersion13                  uint16 = 0x0304
	tlsLegacyVersion13            uint16 = 0x0303
	tlsGroupX25519                uint16 = 29
	tlsGroupX25519MLKEM768        uint16 = 4588
	mlkem768EncapsulationKeySize         = 1184
	x25519PublicKeySize                  = 32
	realitySessionIDSize                 = 32
)

// ClientHello 保存 REALITY 认证所需的 TLS ClientHello 字段。
// Raw 是网络上收到的原始握手消息；AAD 是将 32 字节 Session ID 清零后的副本。
type ClientHello struct {
	Raw             []byte
	AAD             []byte
	Random          [32]byte
	SessionID       []byte
	ServerName      string
	AuthKeyShare    []byte
	HybridKeyShare  bool
}

// replayConn 把预读的 TLS 记录重新交给后续 TLS 握手或 fallback 转发。
type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

// CloseWrite 保留 TCP 半关闭能力，供 fallback 双向转发使用。
func (c *replayConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return nil
}

// readClientHello 有界预读完整 ClientHello，并返回可原样回放的连接。
// 不读取或改写 ClientHello 之后的 TLS 数据。
func readClientHello(conn net.Conn) (*ClientHello, net.Conn, error) {
	reader := bufio.NewReaderSize(conn, 16<<10)
	var wire []byte
	var handshake []byte
	replay := func() net.Conn {
		return &replayConn{
			Conn:   conn,
			reader: io.MultiReader(bytes.NewReader(wire), reader),
		}
	}

	for {
		var header [tlsRecordHeaderSize]byte
		n, err := io.ReadFull(reader, header[:])
		if n > 0 {
			wire = append(wire, header[:n]...)
		}
		if err != nil {
			return nil, replay(), fmt.Errorf("读取 TLS record header 失败: %w", err)
		}
		if header[0] != tlsRecordTypeHandshake {
			return nil, replay(), fmt.Errorf("首个 TLS record 不是握手记录")
		}
		recordVersion := binary.BigEndian.Uint16(header[1:3])
		if recordVersion < 0x0301 || recordVersion > tlsLegacyVersion13 {
			return nil, replay(), fmt.Errorf("TLS record legacy version 非法: 0x%04x", recordVersion)
		}

		recordLen := int(binary.BigEndian.Uint16(header[3:5]))
		if recordLen == 0 || recordLen > maxTLSRecordPayload {
			return nil, replay(), fmt.Errorf("TLS record 长度超出限制: %d", recordLen)
		}
		payload := make([]byte, recordLen)
		n, err = io.ReadFull(reader, payload)
		if n > 0 {
			wire = append(wire, payload[:n]...)
			handshake = append(handshake, payload[:n]...)
		}
		if err != nil {
			return nil, replay(), fmt.Errorf("读取 TLS ClientHello 分片失败: %w", err)
		}
		if len(wire) > maxClientHelloWireSize {
			return nil, replay(), fmt.Errorf("TLS ClientHello 记录总长度超出限制")
		}
		if len(handshake) < 4 {
			continue
		}
		if handshake[0] != tlsHandshakeTypeClientHello {
			return nil, replay(), fmt.Errorf("首个 TLS handshake message 不是 ClientHello")
		}

		messageLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if messageLen == 0 || messageLen > maxClientHelloMessageSize {
			return nil, replay(), fmt.Errorf("ClientHello handshake 长度非法: %d", messageLen)
		}
		if len(handshake) < 4+messageLen {
			continue
		}

		raw := bytes.Clone(handshake[:4+messageLen])
		hello, err := parseClientHello(raw)
		return hello, replay(), err
	}
}

func parseClientHello(raw []byte) (*ClientHello, error) {
	if len(raw) < 4 || raw[0] != tlsHandshakeTypeClientHello {
		return nil, fmt.Errorf("ClientHello handshake header 非法")
	}
	messageLen := int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3])
	if messageLen == 0 || messageLen > maxClientHelloMessageSize || len(raw) != 4+messageLen {
		return nil, fmt.Errorf("ClientHello handshake 长度不匹配")
	}

	body := raw[4:]
	offset := 0
	if len(body) < 2+32+1 {
		return nil, fmt.Errorf("ClientHello 固定字段被截断")
	}
	if binary.BigEndian.Uint16(body[offset:offset+2]) != tlsLegacyVersion13 {
		return nil, fmt.Errorf("ClientHello legacy_version 不是 TLS 1.2")
	}
	offset += 2

	hello := &ClientHello{Raw: bytes.Clone(raw)}
	copy(hello.Random[:], body[offset:offset+32])
	offset += 32

	sessionIDLen := int(body[offset])
	offset++
	if sessionIDLen != realitySessionIDSize || offset+sessionIDLen > len(body) {
		return nil, fmt.Errorf("REALITY Session ID 必须为 32 字节")
	}
	sessionIDStart := 4 + offset
	hello.SessionID = bytes.Clone(body[offset : offset+sessionIDLen])
	offset += sessionIDLen

	if offset+2 > len(body) {
		return nil, fmt.Errorf("ClientHello cipher suites 长度字段被截断")
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if cipherSuitesLen == 0 || cipherSuitesLen%2 != 0 || offset+cipherSuitesLen > len(body) {
		return nil, fmt.Errorf("ClientHello cipher suites 长度非法")
	}
	offset += cipherSuitesLen

	if offset >= len(body) {
		return nil, fmt.Errorf("ClientHello compression methods 长度字段被截断")
	}
	compressionMethodsLen := int(body[offset])
	offset++
	if compressionMethodsLen == 0 || offset+compressionMethodsLen > len(body) {
		return nil, fmt.Errorf("ClientHello compression methods 长度非法")
	}
	offset += compressionMethodsLen

	if offset+2 > len(body) {
		return nil, fmt.Errorf("ClientHello extensions 长度字段被截断")
	}
	extensionsLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if extensionsLen != len(body)-offset {
		return nil, fmt.Errorf("ClientHello extensions 长度不匹配")
	}

	var (
		hasServerName         bool
		hasSupportedVersions  bool
		hasKeyShare           bool
		hasTLS13               bool
	)
	for extensions := body[offset:]; len(extensions) > 0; {
		if len(extensions) < 4 {
			return nil, fmt.Errorf("TLS extension header 被截断")
		}
		extensionType := binary.BigEndian.Uint16(extensions[:2])
		extensionLen := int(binary.BigEndian.Uint16(extensions[2:4]))
		extensions = extensions[4:]
		if extensionLen > len(extensions) {
			return nil, fmt.Errorf("TLS extension 数据被截断")
		}
		data := extensions[:extensionLen]
		extensions = extensions[extensionLen:]

		switch extensionType {
		case tlsExtensionServerName:
			if hasServerName {
				return nil, fmt.Errorf("ClientHello 包含重复 SNI extension")
			}
			hasServerName = true
			name, err := parseServerName(data)
			if err != nil {
				return nil, err
			}
			hello.ServerName = name
		case tlsExtensionSupportedVersions:
			if hasSupportedVersions {
				return nil, fmt.Errorf("ClientHello 包含重复 supported_versions extension")
			}
			hasSupportedVersions = true
			var err error
			hasTLS13, err = parseSupportedVersions(data)
			if err != nil {
				return nil, err
			}
		case tlsExtensionKeyShare:
			if hasKeyShare {
				return nil, fmt.Errorf("ClientHello 包含重复 key_share extension")
			}
			hasKeyShare = true
			share, hybrid, err := parseKeyShares(data)
			if err != nil {
				return nil, err
			}
			hello.AuthKeyShare = share
			hello.HybridKeyShare = hybrid
		}
	}
	if !hasSupportedVersions || !hasTLS13 {
		return nil, fmt.Errorf("ClientHello 未提供 TLS 1.3")
	}
	if !hasKeyShare || len(hello.AuthKeyShare) != x25519PublicKeySize {
		return nil, fmt.Errorf("ClientHello 未提供可用于 REALITY 认证的 X25519 key share")
	}

	hello.AAD = bytes.Clone(raw)
	clear(hello.AAD[sessionIDStart : sessionIDStart+sessionIDLen])
	return hello, nil
}

func parseServerName(data []byte) (string, error) {
	if len(data) < 2 {
		return "", fmt.Errorf("SNI extension 被截断")
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	if listLen == 0 || listLen != len(data)-2 {
		return "", fmt.Errorf("SNI name list 长度非法")
	}
	names := data[2:]
	var serverName string
	for len(names) > 0 {
		if len(names) < 3 {
			return "", fmt.Errorf("SNI name entry 被截断")
		}
		nameType := names[0]
		nameLen := int(binary.BigEndian.Uint16(names[1:3]))
		names = names[3:]
		if nameLen == 0 || nameLen > len(names) {
			return "", fmt.Errorf("SNI hostname 长度非法")
		}
		if nameType == 0 {
			if serverName != "" {
				return "", fmt.Errorf("SNI 包含重复 hostname")
			}
			serverName = string(names[:nameLen])
		}
		names = names[nameLen:]
	}
	return serverName, nil
}

func parseSupportedVersions(data []byte) (bool, error) {
	if len(data) < 3 {
		return false, fmt.Errorf("supported_versions extension 被截断")
	}
	listLen := int(data[0])
	if listLen == 0 || listLen%2 != 0 || listLen != len(data)-1 {
		return false, fmt.Errorf("supported_versions 列表长度非法")
	}
	for versions := data[1:]; len(versions) >= 2; versions = versions[2:] {
		if binary.BigEndian.Uint16(versions[:2]) == tlsVersion13 {
			return true, nil
		}
	}
	return false, nil
}

func parseKeyShares(data []byte) ([]byte, bool, error) {
	if len(data) < 2 {
		return nil, false, fmt.Errorf("key_share extension 被截断")
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	if listLen == 0 || listLen != len(data)-2 {
		return nil, false, fmt.Errorf("key_share 列表长度非法")
	}

	var (
		x25519Share []byte
		hybridShare  []byte
	)
	for entries := data[2:]; len(entries) > 0; {
		if len(entries) < 4 {
			return nil, false, fmt.Errorf("key_share entry header 被截断")
		}
		group := binary.BigEndian.Uint16(entries[:2])
		keyLen := int(binary.BigEndian.Uint16(entries[2:4]))
		entries = entries[4:]
		if keyLen == 0 || keyLen > len(entries) {
			return nil, false, fmt.Errorf("key_share entry 长度非法")
		}
		key := entries[:keyLen]
		entries = entries[keyLen:]

		switch group {
		case tlsGroupX25519:
			if x25519Share != nil || keyLen != x25519PublicKeySize {
				return nil, false, fmt.Errorf("X25519 key share 重复或长度非法")
			}
			x25519Share = bytes.Clone(key)
		case tlsGroupX25519MLKEM768:
			if hybridShare != nil || keyLen != mlkem768EncapsulationKeySize+x25519PublicKeySize {
				return nil, false, fmt.Errorf("X25519MLKEM768 key share 重复或长度非法")
			}
			hybridShare = bytes.Clone(key[mlkem768EncapsulationKeySize:])
		}
	}

	// 与 Xray REALITY 客户端保持一致：若单独 X25519 share 存在，优先用它派生 AuthKey；
	// 否则使用 X25519MLKEM768 hybrid share 尾部的 32 字节 X25519 公钥。
	if x25519Share != nil {
		return x25519Share, hybridShare != nil, nil
	}
	if hybridShare != nil {
		return hybridShare, true, nil
	}
	return nil, false, fmt.Errorf("ClientHello 不包含 X25519 或 X25519MLKEM768 key share")
}
