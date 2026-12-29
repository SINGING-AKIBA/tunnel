package diagnostics

import (
	"time"

	"golang.org/x/sys/unix"
)

func systemHealth() (time.Duration, uint64, error) {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0, 0, err
	}
	return time.Duration(info.Uptime) * time.Second, uint64(info.Totalram) * uint64(info.Unit), nil
}
