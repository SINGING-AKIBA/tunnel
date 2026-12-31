//go:build !linux && !darwin && !windows

package systemproxy

import "os"

func desktop() driver                  { return nil }
func lock(*os.File) error              { return ErrUnsupported }
func protect([]byte) ([]byte, error)   { return nil, ErrUnsupported }
func unprotect([]byte) ([]byte, error) { return nil, ErrUnsupported }
