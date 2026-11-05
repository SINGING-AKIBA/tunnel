package reality

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseClientHelloWithHybridAndStandaloneShares(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [8]byte
	copy(shortID[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	raw := buildClientHelloFixture(t, clientKey, serverKey.PublicKey(), "www.example.com", shortID, time.Now(), true, true)

	hello, err := parseClientHello(raw)
	if err != nil {
		t.Fatalf("解析 ClientHello 失败: %v", err)
	}
	if hello.ServerName != "www.example.com" {
		t.Fatalf("SNI 不匹配: %q", hello.ServerName)
	}
	if !hello.HybridKeyShare {
		t.Fatal("未识别 X25519MLKEM768 hybrid key share")
	}
	if !bytes.Equal(hello.AuthKeyShare, clientKey.PublicKey().Bytes()) {
		t.Fatal("同时存在两种 share 时应优先使用独立 X25519 share")
	}
	if len(hello.SessionID) != realitySessionIDSize {
		t.Fatalf("Session ID 长度错误: %d", len(hello.SessionID))
	}
	if !bytes.Equal(hello.AAD[39:71], make([]byte, realitySessionIDSize)) {
		t.Fatal("REALITY AAD 的 Session ID 字段必须清零")
	}
}

func TestParseClientHelloHybridShareOnly(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := buildClientHelloFixture(t, clientKey, serverKey.PublicKey(), "www.example.com", [8]byte{}, time.Now(), false, true)

	hello, err := parseClientHello(raw)
	if err != nil {
		t.Fatalf("解析 hybrid ClientHello 失败: %v", err)
	}
	if !hello.HybridKeyShare || !bytes.Equal(hello.AuthKeyShare, clientKey.PublicKey().Bytes()) {
		t.Fatal("hybrid share 尾部的 X25519 公钥未正确提取")
	}
}

func TestAuthenticateClientHello(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [8]byte
	copy(shortID[:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef})
	clientTime := time.Now().Truncate(time.Second)
	raw := buildClientHelloFixture(t, clientKey, serverKey.PublicKey(), "www.example.com", shortID, clientTime, true, true)
	hello, err := parseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	config := Config{
		PrivateKey:  serverKey,
		ServerNames: map[string]struct{}{"www.example.com": {}},
		ShortIDs:    map[[8]byte]struct{}{shortID: {}},
		MaxTimeDiff: time.Minute,
	}

	_, info, err := authenticate(hello, config, clientTime.Add(10*time.Second))
	if err != nil {
		t.Fatalf("有效 REALITY 元数据认证失败: %v", err)
	}
	if info.ShortID != shortID || info.ServerName != "www.example.com" {
		t.Fatalf("认证元数据不匹配: %+v", info)
	}
	if !info.ClientTime.Equal(clientTime) {
		t.Fatalf("客户端时间不匹配: got=%s want=%s", info.ClientTime, clientTime)
	}
	if !info.HybridKeyShare {
		t.Fatal("认证结果未记录 hybrid key share")
	}
}

func TestAuthenticateRejectsShortIDAndTimeWindow(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [8]byte
	shortID[0] = 1
	clientTime := time.Now().Truncate(time.Second)
	raw := buildClientHelloFixture(t, clientKey, serverKey.PublicKey(), "www.example.com", shortID, clientTime, false, true)
	hello, err := parseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}

	wrongShortID := shortID
	wrongShortID[0] = 2
	config := Config{
		PrivateKey:  serverKey,
		ServerNames: map[string]struct{}{"www.example.com": {}},
		ShortIDs:    map[[8]byte]struct{}{wrongShortID: {}},
		MaxTimeDiff: time.Minute,
	}
	if _, _, err := authenticate(hello, config, clientTime); err == nil {
		t.Fatal("错误 Short ID 必须被拒绝")
	}

	config.ShortIDs = map[[8]byte]struct{}{shortID: {}}
	if _, _, err := authenticate(hello, config, clientTime.Add(2*time.Minute)); err == nil {
		t.Fatal("超过最大时间差的客户端必须被拒绝")
	}
}

func TestReadClientHelloFragmentedRecordsAndReplay(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := buildClientHelloFixture(t, clientKey, serverKey.PublicKey(), "www.example.com", [8]byte{}, time.Now(), true, true)
	split := 23
	wire := append(tlsRecord(raw[:split]), tlsRecord(raw[split:])...)

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	writeDone := make(chan error, 1)
	go func() {
		_, err := clientConn.Write(wire)
		_ = clientConn.Close()
		writeDone <- err
	}()

	hello, replay, err := readClientHello(serverConn)
	if err != nil {
		t.Fatalf("读取分片 ClientHello 失败: %v", err)
	}
	if hello.ServerName != "www.example.com" {
		t.Fatalf("分片解析后 SNI 不匹配: %q", hello.ServerName)
	}
	got := make([]byte, len(wire))
	if _, err := io.ReadFull(replay, got); err != nil {
		t.Fatalf("读取回放数据失败: %v", err)
	}
	if !bytes.Equal(got, wire) {
		t.Fatal("预读后回放的 TLS 记录与客户端原始数据不一致")
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("写入测试 ClientHello 失败: %v", err)
	}
}

func TestAcceptReturnsReplayConnForInvalidShortID(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [8]byte
	shortID[0] = 1
	raw := buildClientHelloFixture(t, clientKey, serverKey.PublicKey(), "www.example.com", shortID, time.Now(), false, true)
	wire := tlsRecord(raw)

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	writeDone := make(chan error, 1)
	go func() {
		_, err := clientConn.Write(wire)
		_ = clientConn.Close()
		writeDone <- err
	}()

	var wrongShortID [8]byte
	wrongShortID[0] = 2
	config := Config{
		PrivateKey:  serverKey,
		ServerNames: map[string]struct{}{"www.example.com": {}},
		ShortIDs:    map[[8]byte]struct{}{wrongShortID: {}},
		MaxTimeDiff: time.Minute,
	}
	_, _, fallbackConn, err := Accept(t.Context(), serverConn, config)
	if err == nil {
		t.Fatal("错误 Short ID 不应建立 REALITY 连接")
	}
	if fallbackConn == nil {
		t.Fatal("认证失败时必须返回可回放的 fallback 连接")
	}
	got := make([]byte, len(wire))
	if _, err := io.ReadFull(fallbackConn, got); err != nil {
		t.Fatalf("读取 fallback 回放数据失败: %v", err)
	}
	if !bytes.Equal(got, wire) {
		t.Fatal("fallback 未收到完整、未修改的原始 ClientHello")
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("写入测试 ClientHello 失败: %v", err)
	}
}

func TestRealityCertificateUsesAuthKeyHMAC(t *testing.T) {
	authKey := make([]byte, 32)
	if _, err := rand.Read(authKey); err != nil {
		t.Fatal(err)
	}
	certificate, err := newRealityCertificate(authKey)
	if err != nil {
		t.Fatalf("生成 REALITY 证书失败: %v", err)
	}
	publicKey, ok := certificate.Leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("证书公钥不是 Ed25519: %T", certificate.Leaf.PublicKey)
	}
	mac := hmac.New(sha512.New, authKey)
	_, _ = mac.Write(publicKey)
	if !hmac.Equal(certificate.Leaf.Signature, mac.Sum(nil)) {
		t.Fatal("证书签名不是预期的 HMAC-SHA512(AuthKey, Ed25519 public key)")
	}
	if _, ok := certificate.PrivateKey.(ed25519.PrivateKey); !ok {
		t.Fatalf("证书私钥不是 Ed25519: %T", certificate.PrivateKey)
	}
}

func buildClientHelloFixture(
	t *testing.T,
	clientKey *ecdh.PrivateKey,
	serverPublicKey *ecdh.PublicKey,
	serverName string,
	shortID [8]byte,
	clientTime time.Time,
	includeStandaloneX25519 bool,
	includeHybrid bool,
) []byte {
	t.Helper()
	randomBytes := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		t.Fatal(err)
	}

	name := []byte(serverName)
	sniList := make([]byte, 2, 5+len(name))
	binary.BigEndian.PutUint16(sniList, uint16(3+len(name)))
	sniList = append(sniList, 0, byte(len(name)>>8), byte(len(name)))
	sniList = append(sniList, name...)
	var extensions []byte
	extensions = appendTLSUint16Extension(extensions, tlsExtensionServerName, sniList)
	extensions = appendTLSUint16Extension(extensions, tlsExtensionSupportedVersions, []byte{2, 0x03, 0x04})

	var keyShareEntries []byte
	if includeStandaloneX25519 {
		keyShareEntries = appendKeyShareEntry(keyShareEntries, tlsGroupX25519, clientKey.PublicKey().Bytes())
	}
	if includeHybrid {
		hybridShare := make([]byte, mlkem768EncapsulationKeySize+x25519PublicKeySize)
		if _, err := rand.Read(hybridShare[:mlkem768EncapsulationKeySize]); err != nil {
			t.Fatal(err)
		}
		copy(hybridShare[mlkem768EncapsulationKeySize:], clientKey.PublicKey().Bytes())
		keyShareEntries = appendKeyShareEntry(keyShareEntries, tlsGroupX25519MLKEM768, hybridShare)
	}
	keyShareData := make([]byte, 2, 2+len(keyShareEntries))
	binary.BigEndian.PutUint16(keyShareData, uint16(len(keyShareEntries)))
	keyShareData = append(keyShareData, keyShareEntries...)
	extensions = appendTLSUint16Extension(extensions, tlsExtensionKeyShare, keyShareData)

	body := make([]byte, 0, 128+len(extensions))
	body = append(body, 0x03, 0x03)
	body = append(body, randomBytes...)
	body = append(body, realitySessionIDSize)
	body = append(body, make([]byte, realitySessionIDSize)...)
	body = append(body, 0, 4, 0x13, 0x01, 0x13, 0x02)
	body = append(body, 1, 0)
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)

	raw := []byte{tlsHandshakeTypeClientHello, 0, 0, 0}
	messageLen := len(body)
	raw[1] = byte(messageLen >> 16)
	raw[2] = byte(messageLen >> 8)
	raw[3] = byte(messageLen)
	raw = append(raw, body...)

	sharedKey, err := clientKey.ECDH(serverPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := hkdf.Key(sha256.New, sharedKey, randomBytes[:20], "REALITY", 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plainText := make([]byte, 16)
	copy(plainText[:4], []byte{1, 2, 3, 0})
	binary.BigEndian.PutUint32(plainText[4:8], uint32(clientTime.Unix()))
	copy(plainText[8:], shortID[:])
	// 构造时 Session ID 字段保持为零；这正是 REALITY 客户端计算 AEAD AAD 时使用的内容。
	cipherText := aead.Seal(nil, randomBytes[20:], plainText, raw)
	if len(cipherText) != realitySessionIDSize {
		t.Fatalf("REALITY Session ID 密文长度错误: %d", len(cipherText))
	}
	copy(raw[39:39+realitySessionIDSize], cipherText)
	return raw
}

func appendTLSUint16Extension(dst []byte, extensionType uint16, data []byte) []byte {
	dst = append(dst, byte(extensionType>>8), byte(extensionType))
	dst = append(dst, byte(len(data)>>8), byte(len(data)))
	return append(dst, data...)
}

func appendKeyShareEntry(dst []byte, group uint16, key []byte) []byte {
	dst = append(dst, byte(group>>8), byte(group))
	dst = append(dst, byte(len(key)>>8), byte(len(key)))
	return append(dst, key...)
}

func tlsRecord(handshake []byte) []byte {
	record := []byte{tlsRecordTypeHandshake, 0x03, 0x01, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(record, handshake...)
}
