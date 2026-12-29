package main

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"tunnel/deploy"
)

func TestServiceCommands(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("PATH", dir)
	script := "#!/bin/sh\necho \"$*\" > args\nif [ \"$2\" = status ]; then exit 3; fi\n"
	if err := os.WriteFile("systemctl", []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"start", "stop", "restart", "status"} {
		want := action + " tunnel-server.service"
		code := 0
		if action == "status" {
			want = "--no-pager " + want
			code = 3
		}
		if got := serviceCommand(action); got != code {
			t.Fatalf("%s returned %d, want %d", action, got, code)
		}
		got, err := os.ReadFile("args")
		if err != nil || strings.TrimSpace(string(got)) != want {
			t.Fatalf("systemctl args %q, want %q: %v", got, want, err)
		}
	}
}

func TestInstallServiceFiles(t *testing.T) {
	dir, units := t.TempDir(), t.TempDir()
	unit := filepath.Join(units, unitName)
	exe := filepath.Join(dir, "tunnel-server")
	cfg := filepath.Join(dir, "server.json")
	account := serviceAccount{"operator", "ops", os.Getuid(), os.Getgid()}
	stopped := func() error { return nil }
	verify := func(path, content string, mode os.FileMode) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil || string(data) != content {
			t.Fatalf("unexpected contents of %s: %v", path, err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("expected %s to have mode %o", path, mode)
		}
	}
	if err := os.WriteFile(cfg, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installFiles(dir, units, strings.NewReader("first"), account, stopped); err != nil {
		t.Fatal(err)
	}
	verify(unit, serviceUnit(account), 0644)
	verify(exe, "first", 0755)
	if !strings.Contains(deploy.ServerUnit, "ExecStart="+serverDir+"/tunnel-server -c "+serverDir+"/server.json") {
		t.Fatal("installed service and binary paths differ")
	}
	if err := os.WriteFile(unit, []byte("custom"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := installFiles(dir, units, iotest.ErrReader(errors.New("interrupted")), account, stopped); err == nil {
		t.Fatal("expected copy failure")
	}
	verify(exe, "first", 0755)
	if err := installFiles(dir, units, strings.NewReader("second"), account, stopped); err != nil {
		t.Fatal(err)
	}
	verify(exe, "second", 0755)
	verify(unit, "custom", 0644)
	verify(cfg, "original", 0600)
}

func TestInstallServiceAccountChange(t *testing.T) {
	dir, units := t.TempDir(), t.TempDir()
	unit := filepath.Join(units, unitName)
	old := serviceAccount{"before", "ops", 8101, 8102}
	current := serviceAccount{"after", "staff", os.Getuid(), os.Getgid()}
	original := serviceUnit(old)
	if err := os.WriteFile(unit, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	busy := errors.New("running")
	if err := installFiles(dir, units, strings.NewReader("bin"), current, func() error { return busy }); !errors.Is(err, busy) {
		t.Fatalf("切换账号前未检查停服：%v", err)
	}
	if got, _ := os.ReadFile(unit); string(got) != original {
		t.Fatal("停服前修改了服务单元")
	}
	stopped := func() error { return nil }
	if err := installFiles(dir, units, strings.NewReader("bin"), current, stopped); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(unit); string(got) != serviceUnit(current) {
		t.Fatal("没有切换到新的安装账号")
	}
	edited := strings.Replace(serviceUnit(current), "RestartSec=3", "RestartSec=7", 1)
	if err := os.WriteFile(unit, []byte(edited), 0644); err != nil {
		t.Fatal(err)
	}
	if err := installFiles(dir, units, strings.NewReader("new"), old, stopped); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(unit); string(got) != edited {
		t.Fatal("覆盖了管理员手动修改的单元")
	}
}

func TestInstallServiceKeepsDropIns(t *testing.T) {
	dir, units := t.TempDir(), t.TempDir()
	unit := filepath.Join(units, unitName)
	original := serviceUnit(serviceAccount{"before", "ops", 8101, 8102})
	if err := os.WriteFile(unit, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(unit+".d", 0755); err != nil {
		t.Fatal(err)
	}
	override := filepath.Join(unit+".d", "override.conf")
	if err := os.WriteFile(override, []byte("[Service]\nUser=custom\n"), 0644); err != nil {
		t.Fatal(err)
	}
	account := serviceAccount{"after", "staff", os.Getuid(), os.Getgid()}
	if err := installFiles(dir, units, strings.NewReader("bin"), account, func() error {
		return errors.New("不应切换带自定义覆盖配置的服务账号")
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(unit); string(got) != original {
		t.Fatal("自定义覆盖配置存在时修改了服务单元")
	}
}

func TestInstallServiceProtectsData(t *testing.T) {
	for _, link := range []string{"soft", "hard"} {
		t.Run(link, func(t *testing.T) {
			dir, units := t.TempDir(), t.TempDir()
			key := filepath.Join(dir, "control-key.pem")
			other := filepath.Join(t.TempDir(), "other")
			if err := os.WriteFile(other, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			makeLink := os.Symlink
			if link == "hard" {
				makeLink = os.Link
			}
			if err := makeLink(other, key); err != nil {
				t.Fatal(err)
			}
			old := serviceAccount{"before", "ops", 8101, 8102}
			if err := os.WriteFile(filepath.Join(units, unitName), []byte(serviceUnit(old)), 0644); err != nil {
				t.Fatal(err)
			}
			account := serviceAccount{"after", "staff", os.Getuid(), os.Getgid()}
			err := installFiles(dir, units, strings.NewReader("bin"), account, func() error { return nil })
			if err == nil {
				t.Fatalf("迁移不应接受 %s 链接", link)
			}
			if _, err := os.Stat(filepath.Join(dir, "tunnel-server")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("验证失败时不应安装新程序")
			}
			if got, _ := os.ReadFile(other); string(got) != "keep" {
				t.Fatal("修改了链接指向的内容")
			}
		})
	}
}

func TestInstallServiceRejectsLinkedStagingFile(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "tunnel-server")
	staged, err := stageInstallFile(exe, strings.NewReader("test"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	defer staged.discard()
	if err := os.Link(staged.file.Name(), filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	if err := staged.publish(); err == nil {
		t.Fatal("不应发布被额外链接的临时程序")
	}
	if _, err := os.Stat(exe); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("校验失败不应生成可执行文件")
	}
}

func TestInstallServiceMigratesPrivateFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("切换文件属主需要 root")
	}
	dir, units := t.TempDir(), t.TempDir()
	old := serviceAccount{"before", "ops", 8101, 8102}
	other := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(other, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(other, old.uid, old.gid); err != nil {
		t.Skipf("本机不允许变更属主：%v", err)
	}
	if err := os.Chown(dir, old.uid, old.gid); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(units, unitName), []byte(serviceUnit(old)), 0644); err != nil {
		t.Fatal(err)
	}
	files := []string{"server.json", "control-key.pem", "control-cert.pem", "server.json.wireguard.key", "server.json.wireguard-state.json", "wireguard-state.json"}
	for _, name := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("unchanged"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, old.uid, old.gid); err != nil {
			t.Fatal(err)
		}
	}
	root := serviceAccount{"root", "root", 0, 0}
	if err := installFiles(dir, units, iotest.ErrReader(errors.New("interrupted")), root, func() error { return nil }); err == nil {
		t.Fatal("中断安装应返回错误")
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	failure := errors.New("publish failed")
	if err := withServiceData(d, old.uid, root, func() error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("安装失败时未保留原错误：%v", err)
	}
	for _, name := range []string{".", "server.json", "control-key.pem"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || int(info.Sys().(*syscall.Stat_t).Uid) != old.uid {
			t.Fatalf("复制失败后 %s 必须仍可由旧服务账号访问", name)
		}
	}
	for _, account := range []serviceAccount{root, {"after", "staff", 8201, 8202}} {
		if err := installFiles(dir, units, strings.NewReader("bin"), account, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		checkOwner := func(path string, want serviceAccount) {
			t.Helper()
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			stat := info.Sys().(*syscall.Stat_t)
			if int(stat.Uid) != want.uid || int(stat.Gid) != want.gid {
				t.Fatalf("%s 的属主为 %d:%d", path, stat.Uid, stat.Gid)
			}
		}
		checkOwner(dir, account)
		checkOwner(other, old)
		for _, name := range files {
			path := filepath.Join(dir, name)
			checkOwner(path, account)
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "unchanged" {
				t.Fatalf("文件内容发生了变化：%s", name)
			}
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("文件权限发生了变化：%s", name)
			}
		}
	}
	// 安装前已经存在归安装者所有的目录，但默认配置是 root 生成的。
	cfg := filepath.Join(dir, "server.json")
	if err := os.Chown(cfg, 0, 0); err != nil {
		t.Fatal(err)
	}
	after := serviceAccount{"after", "staff", 8201, 8202}
	if err := installFiles(dir, t.TempDir(), strings.NewReader("new"), after, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(cfg); err != nil || int(info.Sys().(*syscall.Stat_t).Uid) != after.uid {
		t.Fatal("首次安装未迁移 root 生成的默认配置")
	}
}

func TestServiceNetworkCapabilities(t *testing.T) {
	unit := strings.ReplaceAll(deploy.ServerUnit, "\r\n", "\n")
	for _, line := range []string{
		"AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW",
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE",
		"NoNewPrivileges=true", "ProtectHome=true", "ProtectSystem=full",
	} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("服务单元缺少 %s", line)
		}
	}
}

func TestInstallerAccount(t *testing.T) {
	for _, name := range []string{"root", "nobody"} {
		t.Run(name, func(t *testing.T) {
			u, err := user.Lookup(name)
			if err != nil {
				t.Skipf("本机没有测试用户 %s", name)
			}
			g, err := user.LookupGroupId(u.Gid)
			if err != nil {
				t.Fatal(err)
			}
			var uid, sudoUser string
			if name != "root" {
				uid, sudoUser = u.Uid, u.Username
			}
			account, err := installerAccount(uid, sudoUser)
			if err != nil {
				t.Fatal(err)
			}
			if account.name != name || account.group != g.Name || strconv.Itoa(account.uid) != u.Uid || strconv.Itoa(account.gid) != u.Gid {
				t.Fatalf("安装用户或主组不正确：%+v", account)
			}
			unit := serviceUnit(account)
			if !strings.Contains(unit, "\nUser="+u.Username+"\nGroup="+g.Name+"\n") {
				t.Fatalf("服务单元没有使用 %s 的主组 %s", name, g.Name)
			}
		})
	}
	for _, v := range [][2]string{{"", "nobody"}, {"-1", ""}, {"00", "root"}, {"4294967295", ""}, {"0", "nonroot"}, {"0", "root\nExecStart=/bin/false"}} {
		if _, err := installerAccount(v[0], v[1]); err == nil {
			t.Errorf("不应接受不完整或不一致的 sudo 身份 %q", v)
		}
	}
}
