package client

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

func wingetPath() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return ""
	}
	return filepath.Join(base, "Microsoft", "WindowsApps", "winget.exe")
}
