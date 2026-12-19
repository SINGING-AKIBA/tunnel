//go:build !windows

package diagnostics

import (
	"context"
	"os/exec"
	"strings"
)

type limitedOutput struct{ strings.Builder }

func (w *limitedOutput) Write(p []byte) (int, error) {
	if n := maxOutput + 1 - w.Len(); n > 0 {
		w.Builder.Write(p[:min(n, len(p))])
	}
	return len(p), nil
}

func platformTask(ctx context.Context, name string) (string, error) {
	var cmd *exec.Cmd
	if name == "get_disk_usage" {
		cmd = exec.CommandContext(ctx, "/bin/df", "-lkP")
	} else {
		cmd = exec.CommandContext(ctx, "/bin/ps", "-A", "-o", "pid=,ucomm=")
	}
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Dir = "/"
	var output limitedOutput
	cmd.Stdout = &output
	err := cmd.Run()
	return output.String(), err
}
