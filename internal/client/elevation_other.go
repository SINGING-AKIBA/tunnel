//go:build !linux && !darwin && !windows

package client

func hasAdminPrivileges() bool {
	return false
}
