package wireguard

import (
	"strings"
	"testing"
	"time"
)

func TestParseNativeWireGuardPeerStats(t *testing.T) {
	// Match the upstream wireguard-go IpcGet field names, including its
	// real zero-valued timestamp for a peer that has never handshaken.
	output := "public_key=" + strings.Repeat("01", 32) + "\n" +
		"last_handshake_time_sec=1796544000\nlast_handshake_time_nsec=123456789\n" +
		"rx_bytes=4080\ntx_bytes=2048\n" +
		"public_key=" + strings.Repeat("02", 32) + "\n" +
		"last_handshake_time_sec=0\nlast_handshake_time_nsec=0\nrx_bytes=0\ntx_bytes=0\n"

	peers, err := parseNativePeerStats(output)
	if err != nil || len(peers) != 2 {
		t.Fatalf("parse two peers: count=%d, err=%v", len(peers), err)
	}
	want := time.Unix(1796544000, 123456789)
	if !peers[0].LastHandshake.Equal(want) || peers[0].ReceiveBytes != 4080 || peers[0].TransmitBytes != 2048 {
		t.Fatalf("completed handshake and counters: got %+v, want handshake %v", peers[0], want)
	}
	if !peers[1].LastHandshake.IsZero() {
		t.Fatalf("a peer without a handshake got timestamp %v", peers[1].LastHandshake)
	}
}
