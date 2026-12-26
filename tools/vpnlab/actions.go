package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const repository = "SINGING-AKIBA/tunnel"
const handoffWorkflow = "windows-linux-vpn-handoff.yml"

// Only non-secret IDs may be passed on the command line. Keep gh diagnostics
// private: API errors can echo request metadata.
func gh(ctx context.Context, in []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", append(args, "--repo", repository)...)
	cmd.Stdin = bytes.NewReader(in)
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1", "GH_DEBUG=", "GH_HOST=github.com")
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

type actionRun struct {
	secret, id string
	attached   bool
}

// A dispatch response can arrive before the job has its secrets. Remove the
// unique secret on authenticated admission, and retry on any exit.
func (r *actionRun) forget() {
	if r.secret == "" {
		return
	}
	if _, err := gh(context.Background(), nil, "secret", "delete", r.secret, "--app", "actions"); err != nil {
		fmt.Fprintln(os.Stderr, "请核对临时 GitHub Secret 是否已清理", r.secret)
		return
	}
	r.secret = ""
}

func (r *actionRun) dispatch(ctx context.Context, s session, ref string) error {
	if ref != "master" && ref != "codex/linux-windows-vpn-lab" {
		return errors.New("仅支持本项目的联调分支或 master")
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return err
	}
	id := strings.ToUpper(hex.EncodeToString(idBytes))
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	r.secret = "TUNNEL_VPN_LAB_" + id
	if _, err := gh(ctx, data, "secret", "set", r.secret, "--app", "actions"); err != nil {
		return errors.New("未能设置本次会话密钥，请检查 gh 登录、网络和仓库 Actions Secrets 权限")
	}
	out, err := gh(ctx, nil, "workflow", "run", handoffWorkflow, "--ref", ref, "-f", "lab_id="+id)
	if err != nil {
		return errors.New("未能启动联调工作流，请检查 GitHub Actions 权限与分支")
	}
	match := regexp.MustCompile("https://github[.]com/" + repository + "/actions/runs/([0-9]+)").FindStringSubmatch(out)
	if len(match) != 2 {
		return errors.New("未能读取联调任务编号，请使用能返回运行链接的 GitHub CLI")
	}
	r.id = match[1]
	fmt.Println("Linux CI", match[0])
	return nil
}

func (r *actionRun) finished(ctx context.Context) bool {
	if r.id == "" {
		return true
	}
	out, err := gh(ctx, nil, "run", "view", r.id, "--json", "status", "--jq", ".status")
	return err == nil && out == "completed"
}

func (r *actionRun) stop() {
	r.forget()
	// Once attached, closing the two relay mappings lets the runner finish
	// its own cleanup. Only cancel jobs stranded during setup.
	if r.id != "" && !r.attached && !r.finished(context.Background()) {
		if _, err := gh(context.Background(), nil, "run", "cancel", r.id); err != nil {
			fmt.Fprintln(os.Stderr, "请核对 Linux 测试任务是否已结束", r.id)
		}
	}
}
