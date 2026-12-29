//go:build windows || linux || darwin

package diagnostics

import (
	"strings"
	"testing"
)

func TestSystemHealth(t *testing.T) {
	out, err := run(t.Context(), "get_system_health")
	if err != nil || !strings.Contains(out.Output, "本机时间") || !strings.Contains(out.Output, "运行时间") || !strings.Contains(out.Output, "物理内存") || strings.Contains(out.Output, "内存 0 MiB") {
		t.Fatalf("system health %+v: %v", out, err)
	}
}
