package tls

import "sync"

// These maps are optional REALITY fingerprint hints. The internal listener
// does not run active target probing; absent entries intentionally disable
// post-handshake record and compatibility-CCS mimicry.
var (
	GlobalPostHandshakeRecordsLens sync.Map
	GlobalMaxCSSMsgCount           sync.Map
)
