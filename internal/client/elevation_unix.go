//go:build linux || darwin

package client

import "os"

func hasAdminPrivileges() bool {
	return os.Geteuid() == 0
}
