package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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
		err = installService(systemctl, run)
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
		// 服务未启动时 systemctl status 也会返回非零状态码。
		return exit.ExitCode()
	}
	fmt.Fprintln(os.Stderr, "管理 tunnel-server 服务失败:", err)
	return 1
}

func installService(systemctl string, run func(...string) error) error {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return fmt.Errorf("未检测到运行中的 systemd: %w", err)
	}
	account, err := installerAccount(os.Getenv("SUDO_UID"), os.Getenv("SUDO_USER"))
	if err != nil {
		return err
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer self.Close()
	checkStopped := func() error {
		out, err := exec.Command(systemctl, "show", "--property=ActiveState", "--value", unitName).Output()
		if err != nil {
			return fmt.Errorf("无法确认旧服务已停止: %w", err)
		}
		switch strings.TrimSpace(string(out)) {
		case "inactive", "failed":
			return nil
		}
		return errors.New("切换运行账号前，请先备份配置和密钥并执行 systemctl stop tunnel-server，再重新安装")
	}
	if err := installFiles(serverDir, unitDir, self, account, checkStopped); err != nil {
		return err
	}
	if err := run("daemon-reload"); err != nil {
		return err
	}
	if err := run("enable", unitName); err != nil {
		return err
	}
	fmt.Println("已安装并启用 tunnel-server 开机自启。默认配置 /opt/tunnel/server.json。")
	fmt.Println("启动请执行 sudo systemctl start tunnel-server，更新运行中的服务请执行 sudo systemctl restart tunnel-server。")
	return nil
}

func installFiles(dir, units string, binary io.Reader, account serviceAccount, checkStopped func() error) error {
	unit := filepath.Join(units, unitName)
	previousUID, managed, err := installedUnitOwner(unit)
	if err != nil {
		return err
	}
	if managed && previousUID >= 0 && previousUID != account.uid {
		if err := checkStopped(); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0750); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	exe, err := stageInstallFile(filepath.Join(dir, "tunnel-server"), binary, 0755)
	if err != nil {
		return err
	}
	defer exe.discard()
	if !managed {
		fmt.Println("保留自定义服务单元、覆盖配置和目录属主，请核对 User、Group、ExecStart 以及 CAP_NET_ADMIN 和 CAP_NET_RAW。")
		return exe.publish()
	}
	service, err := stageInstallFile(unit, strings.NewReader(serviceUnit(account)), 0644)
	if err != nil {
		return err
	}
	defer service.discard()
	if err := withServiceData(d, previousUID, account, func() error {
		if err := exe.publish(); err != nil {
			return err
		}
		return service.publish()
	}); err != nil {
		return err
	}
	fmt.Printf("服务单元运行账号 %s，主组 %s。请确认该账号可访问自定义配置路径和密钥。\n", account.name, account.group)
	return nil
}

type stagedInstallFile struct {
	file *os.File
	path string
}

// 切换属主前完成两次写入，避免复制中断导致旧服务无法继续读取配置。
func stageInstallFile(path string, src io.Reader, mode os.FileMode) (*stagedInstallFile, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".tunnel-install-*")
	if err != nil {
		return nil, err
	}
	staged := &stagedInstallFile{f, path}
	_, err = io.Copy(f, src)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		staged.discard()
		return nil, err
	}
	return staged, nil
}

func (f *stagedInstallFile) discard() {
	if f.file != nil {
		f.file.Close()
		os.Remove(f.file.Name())
	}
}

func (f *stagedInstallFile) publish() error {
	// 旧账号可能曾经拥有目录。保留原文件描述符直至确认路径仍指向同一独立文件。
	original, err := f.file.Stat()
	if err != nil {
		return err
	}
	temp := f.file.Name()
	info, err := os.Lstat(temp)
	if err != nil || !os.SameFile(original, info) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("安装临时文件发生变化，请检查目录权限后重试")
	}
	if err := f.file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp, f.path); err != nil {
		return err
	}
	f.file = nil
	return nil
}
