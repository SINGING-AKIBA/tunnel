package server

import "testing"

// TestExtractSNINoPanic 覆盖公网可达的 TLS ClientHello 解析：
// 畸形记录不能让服务端 panic（原来一条 49 字节的探针就能打死整个进程）。
func TestExtractSNINoPanic(t *testing.T) {
	// 声称 extensionsLen=0xFFFF，但记录里一个扩展字节都没有
	probe := make([]byte, 44)
	probe[0] = 0x01 // ClientHello
	probe[38] = 0   // Session ID 长度
	probe[39], probe[40] = 0, 0
	probe[41] = 0 // Compression 长度
	probe[42], probe[43] = 0xFF, 0xFF
	raw := append([]byte{0x16, 0x03, 0x01, 0x00, 0x2C}, probe...)

	cases := map[string][]byte{
		"空":         nil,
		"只有记录头":     {0x16, 0x03, 0x01, 0x00, 0x00},
		"非 ClientHello": {0x16, 0x03, 0x01, 0x00, 0x01, 0x02},
		"扩展长度越界":    probe[:0:0], // 占位，下面覆盖
		"截断到一半":     raw[:30],
		"扩展长度虚报":    raw,
	}
	cases["扩展长度越界"] = raw

	for name, in := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s: extractSNI panic: %v", name, r)
				}
			}()
			_ = extractSNI(in)
		}()
	}
}

// TestGuardConnRecovers 连接处理协程的 panic 兜底必须吞掉 panic。
func TestGuardConnRecovers(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer guardConn("测试")
		panic("模拟解析越界")
	}()
	<-done // panic 没被兜住的话整个测试进程会挂掉
}
