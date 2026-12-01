//go:build windows

package client

import "golang.org/x/sys/windows"

func hasAdminPrivileges() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
