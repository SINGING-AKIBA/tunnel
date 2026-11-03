package msg

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type chunkReader struct {
	r *bytes.Reader
	n int
}

func (r chunkReader) Read(p []byte) (int, error) {
	if len(p) > r.n {
		p = p[:r.n]
	}
	return r.r.Read(p)
}

func TestDatagramFramesPreserveBoundaries(t *testing.T) {
	var wire bytes.Buffer
	packets := [][]byte{[]byte("first"), {}, []byte("a longer second packet"), bytes.Repeat([]byte{0x5a}, MaxDatagramPayload)}
	for _, packet := range packets {
		if err := WriteDatagram(&wire, packet); err != nil {
			t.Fatalf("写入数据报失败: %v", err)
		}
	}
	reader := chunkReader{r: bytes.NewReader(wire.Bytes()), n: 3}
	for i, want := range packets {
		got, err := ReadDatagram(reader)
		if err != nil {
			t.Fatalf("读取第 %d 个数据报失败: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("第 %d 个数据报不一致: got=%d bytes want=%d bytes", i, len(got), len(want))
		}
	}
	if _, err := ReadDatagram(reader); !errors.Is(err, io.EOF) {
		t.Fatalf("所有帧读取完毕后期望 EOF，得到 %v", err)
	}
}

func TestWriteDatagramRejectsOversizedPayload(t *testing.T) {
	err := WriteDatagram(io.Discard, make([]byte, MaxDatagramPayload+1))
	if err == nil {
		t.Fatal("超出最大 UDP payload 应被拒绝")
	}
}

func TestReadDatagramRejectsTruncatedPayload(t *testing.T) {
	wire := []byte{0, 4, 'a', 'b'}
	if _, err := ReadDatagram(bytes.NewReader(wire)); err == nil {
		t.Fatal("截断的数据报必须返回错误")
	}
}

func TestReadDatagramRejectsInvalidLength(t *testing.T) {
	for _, length := range []uint16{MaxDatagramPayload + 1, 65535} {
		wire := []byte{byte(length >> 8), byte(length)}
		if _, err := ReadDatagram(bytes.NewReader(wire)); err == nil {
			t.Fatalf("长度 %d 超过协议上限，必须拒绝", length)
		}
	}
}

func TestReadDatagramRejectsTruncatedHeader(t *testing.T) {
	if _, err := ReadDatagram(bytes.NewReader([]byte{0})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("截断的帧头应返回 UnexpectedEOF，得到 %v", err)
	}
}
