package wireguard

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func parseNativePeerStats(ipc string) ([]PeerStats, error) {
	stats := make([]PeerStats, 0, 1)
	var current *PeerStats
	var handshakeSeconds int64
	var handshakeNanos int64
	flush := func() {
		if current == nil {
			return
		}
		if handshakeSeconds > 0 || handshakeNanos > 0 {
			current.LastHandshake = time.Unix(handshakeSeconds, handshakeNanos)
		}
		stats = append(stats, *current)
		current = nil
		handshakeSeconds = 0
		handshakeNanos = 0
	}
	for _, line := range strings.Split(ipc, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			flush()
			decoded, err := hex.DecodeString(value)
			if err != nil || len(decoded) != 32 {
				return nil, fmt.Errorf("parse native WireGuard peer public key")
			}
			var publicKey wgtypes.Key
			copy(publicKey[:], decoded)
			current = &PeerStats{PublicKey: publicKey.String()}
		case "last_handshake_time_sec":
			handshakeSeconds, _ = strconv.ParseInt(value, 10, 64)
		case "last_handshake_time_nsec":
			handshakeNanos, _ = strconv.ParseInt(value, 10, 64)
		case "rx_bytes":
			if current != nil {
				current.ReceiveBytes, _ = strconv.ParseUint(value, 10, 64)
			}
		case "tx_bytes":
			if current != nil {
				current.TransmitBytes, _ = strconv.ParseUint(value, 10, 64)
			}
		}
	}
	flush()
	return stats, nil
}
