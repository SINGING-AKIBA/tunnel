// Package udptunnel frames UDP datagrams over a reliable byte stream.
package udptunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const MaxPayload = 65507

var ErrPacketTooLarge = errors.New("UDP datagram exceeds maximum payload")

// WritePacket writes one UDP datagram as a 2-byte big-endian length plus payload.
func WritePacket(w io.Writer, payload []byte) error {
	if len(payload) > MaxPayload {
		return ErrPacketTooLarge
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(payload)))
	if err := writeFull(w, header[:]); err != nil {
		return fmt.Errorf("write UDP frame header: %w", err)
	}
	if err := writeFull(w, payload); err != nil {
		return fmt.Errorf("write UDP frame payload: %w", err)
	}
	return nil
}

// ReadPacket reads exactly one framed UDP datagram. A zero-length datagram is valid.
func ReadPacket(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n > MaxPayload {
		return nil, ErrPacketTooLarge
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
