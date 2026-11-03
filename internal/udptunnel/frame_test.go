package udptunnel

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestPacketRoundTripPreservesDatagramBoundaries(t *testing.T) {
	var stream bytes.Buffer
	packets := [][]byte{[]byte("one"), []byte("a much longer packet"), {}, []byte("last")}
	for _, packet := range packets {
		if err := WritePacket(&stream, packet); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range packets {
		got, err := ReadPacket(&stream)
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("packet %d: got %q, want %q", i, got, want)
		}
	}
	if _, err := ReadPacket(&stream); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

type shortWriter struct{ bytes.Buffer }
func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > 1 {
		return w.Buffer.Write(p[:1])
	}
	return w.Buffer.Write(p)
}

func TestWritePacketHandlesShortWrites(t *testing.T) {
	w := &shortWriter{}
	want := []byte("partial writes")
	if err := WritePacket(w, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPacket(&w.Buffer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestWritePacketRejectsOversize(t *testing.T) {
	if err := WritePacket(io.Discard, make([]byte, MaxPayload+1)); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("expected ErrPacketTooLarge, got %v", err)
	}
}
