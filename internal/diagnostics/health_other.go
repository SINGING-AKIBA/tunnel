//go:build !linux && !windows && !darwin

package diagnostics

import (
	"errors"
	"time"
)

func systemHealth() (time.Duration, uint64, error) {
	return 0, 0, errors.New("此平台暂不支持读取运行时间和内存")
}
