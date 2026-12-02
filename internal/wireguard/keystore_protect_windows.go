//go:build windows

package wireguard

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	dpapiKeyPrefix         = "TUNNEL-DPAPI-V1\x00"
	cryptProtectUIForbidden = 0x1
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

var (
	crypt32DLL               = syscall.NewLazyDLL("crypt32.dll")
	cryptProtectDataProc     = crypt32DLL.NewProc("CryptProtectData")
	cryptUnprotectDataProc   = crypt32DLL.NewProc("CryptUnprotectData")
	kernel32DLL              = syscall.NewLazyDLL("kernel32.dll")
	localFreeProc            = kernel32DLL.NewProc("LocalFree")
)

func protectKeyMaterial(data []byte) ([]byte, error) {
	protected, err := callDPAPI(data, true)
	if err != nil {
		return nil, err
	}
	return append([]byte(dpapiKeyPrefix), protected...), nil
}

func unprotectKeyMaterial(data []byte) ([]byte, bool, error) {
	prefix := []byte(dpapiKeyPrefix)
	if !bytes.HasPrefix(data, prefix) {
		// Older Tunnel releases stored the private key as a 0600 file. Read it
		// once and migrate it to user-scoped DPAPI protection on the next Save.
		return append([]byte(nil), data...), true, nil
	}
	plain, err := callDPAPI(data[len(prefix):], false)
	return plain, false, err
}

func callDPAPI(data []byte, protect bool) ([]byte, error) {
	var input dataBlob
	if len(data) > 0 {
		input.cbData = uint32(len(data))
		input.pbData = &data[0]
	}
	var output dataBlob
	var result uintptr
	var callErr error
	if protect {
		result, _, callErr = cryptProtectDataProc.Call(
			uintptr(unsafe.Pointer(&input)), 0, 0, 0, 0,
			cryptProtectUIForbidden, uintptr(unsafe.Pointer(&output)),
		)
	} else {
		result, _, callErr = cryptUnprotectDataProc.Call(
			uintptr(unsafe.Pointer(&input)), 0, 0, 0, 0,
			cryptProtectUIForbidden, uintptr(unsafe.Pointer(&output)),
		)
	}
	runtime.KeepAlive(data)
	if result == 0 {
		if callErr == syscall.Errno(0) {
			return nil, errors.New("Windows DPAPI operation failed")
		}
		return nil, fmt.Errorf("Windows DPAPI operation failed: %w", callErr)
	}
	if output.pbData == nil {
		return nil, errors.New("Windows DPAPI returned an empty result")
	}
	defer localFreeProc.Call(uintptr(unsafe.Pointer(output.pbData)))
	if output.cbData == 0 {
		return nil, errors.New("Windows DPAPI returned an empty result")
	}
	return append([]byte(nil), unsafe.Slice(output.pbData, int(output.cbData))...), nil
}
