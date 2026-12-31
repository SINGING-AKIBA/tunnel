package systemproxy

import (
	"os"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 仅操作当前用户的默认 LAN 连接，保留拨号连接、WinHTTP 和系统服务设置。
// 通过 WinINet 读写同一组选项，避免注册表和 Internet 选项中的状态不一致。
type wininet struct{}

func desktop() driver { return wininet{} }

var (
	wininetDLL  = windows.NewLazySystemDLL("wininet.dll")
	queryOption = wininetDLL.NewProc("InternetQueryOptionW")
	setOption   = wininetDLL.NewProc("InternetSetOptionW")
	globalFree  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

const (
	perConnectionOption = 75
	settingsChanged     = 39
	refresh             = 37
	connFlags           = 1
	connProxy           = 2
	connBypass          = 3
	connURL             = 4
	connFlagsUI         = 10
	direct              = 1
	proxy               = 2
	autoURL             = 4
	autoDetect          = 8
)

// INTERNET_PER_CONN_OPTIONW 的 union 至少占一个 FILETIME。
// 不将 DWORD 标记位存入 Go 的指针字段。
type option struct {
	code  uint32
	value uint64
}
type optionList struct {
	size       uint32
	connection *uint16
	count      uint32
	failed     uint32
	options    *option
}

var optionKeys = [...]string{"flags", "server", "bypass", "url"}

func options(flags uint32) (*optionList, []option) {
	a := []option{{code: flags}, {code: connProxy}, {code: connBypass}, {code: connURL}}
	return &optionList{size: uint32(unsafe.Sizeof(optionList{})), count: uint32(len(a)), options: &a[0]}, a
}

func (wininet) read(string) (settings, error) {
	// FLAGS_UI 可保留用户选择的“自动检测设置”，即使本次自动检测失败。
	list, a := options(connFlagsUI)
	size := list.size
	ok, _, _ := queryOption.Call(0, perConnectionOption, uintptr(unsafe.Pointer(list)), uintptr(unsafe.Pointer(&size)))
	s := settings{"flags": strconv.FormatUint(a[0].value, 10)}
	for i := 1; i < len(a); i++ {
		p := *(**uint16)(unsafe.Pointer(&a[i].value))
		s[optionKeys[i]] = windows.UTF16PtrToString(p)
		if p != nil {
			globalFree.Call(uintptr(unsafe.Pointer(p)))
		}
	}
	if ok == 0 || a[0].value > 15 {
		return nil, errSettings
	}
	return s, nil
}

func (wininet) active(s settings) bool {
	flags, err := strconv.Atoi(s["flags"])
	return err != nil || flags&(proxy|autoURL|autoDetect) != 0
}

func (wininet) plan(before settings, mode, target string) (settings, error) {
	flags, err := strconv.ParseUint(before["flags"], 10, 4)
	if err != nil || flags == 0 || len(before) != len(optionKeys) {
		return nil, errSnapshot
	}
	s := settings{"server": "", "bypass": "", "url": ""}
	if mode == "pac" {
		s["flags"] = strconv.Itoa(direct | autoURL)
		s["url"] = target
	} else {
		s["flags"] = strconv.Itoa(direct | proxy)
		s["server"] = target
		s["bypass"] = "localhost;127.*;[::1]"
	}
	return s, nil
}

func (wininet) write(_, s settings) error {
	list, a := options(connFlags)
	flags, err := strconv.ParseUint(s["flags"], 10, 4)
	if err != nil {
		return errSettings
	}
	a[0].value = flags
	var refs [len(optionKeys)]*uint16
	for i := 1; i < len(a); i++ {
		p, err := windows.UTF16PtrFromString(s[optionKeys[i]])
		if err != nil {
			return errSettings
		}
		refs[i] = p
		*(**uint16)(unsafe.Pointer(&a[i].value)) = p
	}
	ok, _, _ := setOption.Call(0, perConnectionOption, uintptr(unsafe.Pointer(list)), uintptr(list.size))
	runtime.KeepAlive(refs)
	if ok == 0 {
		return errSettings
	}
	// 通知遵循当前用户系统代理的应用刷新设置。
	changed, _, _ := setOption.Call(0, settingsChanged, 0, 0)
	refreshed, _, _ := setOption.Call(0, refresh, 0, 0)
	if changed == 0 || refreshed == 0 {
		return errSettings
	}
	return nil
}

func lock(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
}

// 原代理 URL 可能含有凭据。Windows 绿色版数据目录可能被共享，额外使用当前用户的 DPAPI 保护。
func protect(data []byte) ([]byte, error)   { return dpapi(data, true) }
func unprotect(data []byte) ([]byte, error) { return dpapi(data, false) }

func dpapi(data []byte, save bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errSnapshot
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var err error
	if save {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil || out.Data == nil {
		return nil, errSnapshot
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}
