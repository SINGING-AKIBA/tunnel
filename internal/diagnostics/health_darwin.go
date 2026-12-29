package diagnostics

import (
	"time"

	"golang.org/x/sys/unix"
)

func systemHealth() (time.Duration, uint64, error) {
	boot, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return 0, 0, err
	}
	memory, err := unix.SysctlUint64("hw.memsize")
	return time.Since(time.Unix(boot.Unix())), memory, err
}
