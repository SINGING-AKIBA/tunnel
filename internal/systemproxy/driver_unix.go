//go:build linux || darwin

package systemproxy

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func lock(f *os.File) error {
	info, err := f.Stat()
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return errSnapshot
	}
	var stat unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &stat); err != nil || stat.Uid != uint32(os.Geteuid()) {
		return errSnapshot
	}
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func protect(data []byte) ([]byte, error)   { return data, nil }
func unprotect(data []byte) ([]byte, error) { return data, nil }

// 固定系统命令，不拼接 shell，敏感信息不进命令行或错误响应。
func run(input, program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		return "", errSettings
	}
	return strings.TrimSpace(string(out)), nil
}
