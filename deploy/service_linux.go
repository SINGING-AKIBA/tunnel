// Package deploy embeds the Linux service unit used by the server installer.
package deploy

import _ "embed"

//go:embed tunnel-server.service
var ServerUnit string
