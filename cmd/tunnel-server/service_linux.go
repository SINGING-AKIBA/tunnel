package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"tunnel/deploy"
)

const (
	serverDir = "/opt/tunnel"
	unitName  = "tunnel-server.service"
	unitDir   = "/etc/systemd/system"
)

func serviceCommand(action string) int {
	if action == "install" && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "安装服务需要 root 权限，请使用 sudo。")
		return 1
	}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		fmt.Fprintln(os.Stderr, "找不到 systemctl，请在使用 systemd 的 Linux 上管理服务。")
		return 1
	}
	run := func(args ...string) error {
		cmd := exec.Command(systemctl, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
	if action == "install" {
		err = installService(run)
	} else if action == "status" {
		err = run("--no-pager", "status", unitName)
	} else {
		err = run(action, unitName)
	}
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() > 0 {
		// systemctl status also returns a nonzero code for an inactive unit.
		return exit.ExitCode()
	}
	fmt.Fprintln(os.Stderr, "管理 tunnel-server 服务失败:", err)
	return 1
}

func installService(run func(...string) error) error {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return fmt.Errorf("未检测到运行中的 systemd: %w", err)
	}
	account, err := user.Lookup("tunnel")
	var missing user.UnknownUserError
	if errors.As(err, &missing) {
		add := exec.Command("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", "tunnel")
		add.Stderr = os.Stderr
		if err := add.Run(); err != nil {
			return err
		}
		account, err = user.Lookup("tunnel")
	}
	if err != nil {
		return err
	}
	group, err := user.LookupGroup("tunnel")
	if err != nil {
		return err
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(group.Gid)
	if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 {
		return errors.New("需要非 root 的 tunnel 用户和组")
	}
	if err := os.Mkdir(serverDir, 0750); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// The download may already be in /opt/tunnel. Only adjust the directory
	// itself, never follow a link or recursively change data file ownership.
	dir, err := os.OpenFile(serverDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	owner := info.Sys().(*syscall.Stat_t).Uid
	if owner == 0 {
		if err := dir.Chown(uid, gid); err != nil {
			return err
		}
	} else if int(owner) != uid {
		return errors.New("/opt/tunnel 已属于其他用户，请核对目录归属后再安装")
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer self.Close()
	if err := installFiles(serverDir, unitDir, self); err != nil {
		return err
	}
	if err := run("daemon-reload"); err != nil {
		return err
	}
	if err := run("enable", unitName); err != nil {
		return err
	}
	fmt.Println("已安装并启用 tunnel-server 开机自启。默认配置 /opt/tunnel/server.json，请确认 tunnel 用户有读写权限。")
	fmt.Println("启动请执行 sudo ./tunnel-server start，更新运行中的服务请执行 sudo ./tunnel-server restart。")
	return nil
}

func installFiles(dir, units string, binary io.Reader) error {
	unit := filepath.Join(units, unitName)
	info, err := os.Lstat(unit)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := installFile(unit, strings.NewReader(strings.ReplaceAll(deploy.ServerUnit, "\r\n", "\n")), 0644); err != nil {
			return err
		}
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		return fmt.Errorf("已有服务文件 %s 不是常规文件，请检查其指向", unit)
	default:
		fmt.Println("保留已有服务文件", unit)
	}
	return installFile(filepath.Join(dir, "tunnel-server"), binary, 0755)
}

// Write beside the destination so upgrades never truncate a running binary.
func installFile(path string, src io.Reader, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tunnel-install-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.Copy(f, src)
	if err == nil {
		err = f.Chmod(mode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
