package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func systemHealth() (time.Duration, uint64, error) {
	// MEMORYSTATUSEX 含两个 DWORD 和七个 DWORDLONG。
	var memory struct {
		Length, Load uint32
		TotalPhys    uint64
		_            [6]uint64
	}
	memory.Length = uint32(unsafe.Sizeof(memory))
	status := windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")
	if ok, _, err := status.Call(uintptr(unsafe.Pointer(&memory))); ok == 0 {
		return 0, 0, err
	}
	return windows.DurationSinceBoot(), memory.TotalPhys, nil
}

// 使用只读系统调用，避免继承高权限客户端的 Shell 和配置脚本。
func platformTask(ctx context.Context, name string) (string, error) {
	var out strings.Builder
	if name == "get_disk_usage" {
		drives, err := windows.GetLogicalDrives()
		if err != nil {
			return "", err
		}
		out.WriteString("盘符\t可用字节\t总字节\n")
		for i := 0; i < 26; i++ {
			if drives&(1<<i) == 0 {
				continue
			}
			if err := ctx.Err(); err != nil {
				return "", err
			}
			root := fmt.Sprintf("%c:\\", 'A'+i)
			p, err := windows.UTF16PtrFromString(root)
			if err != nil {
				return "", err
			}
			if windows.GetDriveType(p) != windows.DRIVE_FIXED {
				continue
			}
			var free, total uint64
			if err := windows.GetDiskFreeSpaceEx(p, &free, &total, nil); err != nil {
				fmt.Fprintf(&out, "%s\t无法读取\n", root)
				continue
			}
			fmt.Fprintf(&out, "%s\t%d\t%d\n", root, free, total)
		}
		return out.String(), nil
	}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	out.WriteString("PID\t程序名\n")
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		fmt.Fprintf(&out, "%d\t%s\n", entry.ProcessID, windows.UTF16ToString(entry.ExeFile[:]))
		if out.Len() > maxOutput {
			return out.String(), nil
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return "", err
	}
	return out.String(), nil
}
