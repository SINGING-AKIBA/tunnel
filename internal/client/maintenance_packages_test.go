package client

import (
	"slices"
	"testing"
)

func TestPackageActionUsesLocalManagerOnly(t *testing.T) {
	for _, manager := range []string{"winget", "apt", "brew", "brew-cask"} {
		for _, bad := range []string{"", "../test", "-option", "file:thing", "https://example.test/a", "a;b", "foo bar", "foo*", "app.deb/", "a=b", "one\ntwo", "thing-", "thing+", "tap/custom/pkg"} {
			if _, err := packageArgs(manager, "install", bad); err == nil {
				t.Fatalf("%s 接受无效包标识 %q", manager, bad)
			}
		}
	}
	for _, tt := range []struct{ manager, action, id, required string }{
		{"winget", "install", "VideoLAN.VLC", "--no-upgrade"},
		{"winget", "upgrade", "Mozilla.Firefox", "--exact"},
		{"winget", "check", "Mozilla.Firefox", "list"},
		{"apt", "install", "jq", "--no-upgrade"},
		{"apt", "upgrade", "python3.12", "--only-upgrade"},
		{"apt", "check", "jq", "--show"},
		{"brew", "install", "redis", "homebrew/core/redis"},
		{"brew-cask", "upgrade", "firefox", "homebrew/cask/firefox"},
		{"brew", "check", "redis", "--versions"},
		{"brew-cask", "check", "firefox", "--cask"},
	} {
		args, err := packageArgs(tt.manager, tt.action, tt.id)
		if err != nil || !slices.Contains(args, tt.required) {
			t.Fatalf("包管理器参数不正确 %s %v %v", tt.manager, args, err)
		}
		if _, err := packageArgs(tt.manager, "exec", tt.id); err == nil {
			t.Fatal("接受未授权的动作")
		}
	}
}

func TestPackageVersionOnlyReportsExactMatch(t *testing.T) {
	for _, tt := range []struct{ manager, id, output, want string }{
		{"apt", "jq", "installed 1:1.7.1-3+deb13u1\n", "1:1.7.1-3+deb13u1"},
		{"apt", "jq", "config-files 1.2", ""},
		{"apt", "jq", "installed 1.0\ninstalled 2.0", ""},
		{"winget", "Mozilla.Firefox", "Name  Id  Version  Available  Source\r\nMozilla Firefox   Mozilla.Firefox  128.0.2  130  winget\r\n", "128.0.2"},
		{"winget", "Mozilla.Firefox", "Other  Mozilla.FirefoxESR  130", ""},
		{"winget", "Git.Git", "Git  Git.Git 2.53.0.2 2.56.1.2", "2.53.0.2"},
		{"winget", "Git.Git", "Git  Git.Git Unknown 2.56.1.2", ""},
		{"winget", "Git.Git", "Git  Git.Git 1.0\nGit  Git.Git 2.0", ""},
		{"brew", "python@3.13", "python@3.13 3.13.5_1\n", "3.13.5_1"},
		{"brew-cask", "firefox", "homebrew/cask/firefox 138.2", "138.2"},
		{"brew", "jq", "thirdparty/tools/jq 1.0", ""},
		{"brew", "jq", "jq https://invalid.test/", ""},
	} {
		if got := installedVersion(tt.manager, tt.id, tt.output); got != tt.want {
			t.Errorf("%s %s 版本结果 %q，预期 %q", tt.manager, tt.id, got, tt.want)
		}
	}
	pm := []packageManager{{ID: "apt", CheckOnly: true}}
	if _, err := packageTask(pm, "apt", "install", "jq"); err == nil {
		t.Fatal("只读账号允许安装")
	}
	if _, err := packageTask(pm, "apt", "check", "jq"); err != nil {
		t.Fatal(err)
	}
}

func TestWingetUnchangedResults(t *testing.T) {
	if !wingetUnchanged("upgrade", 0x8A15002B) || !wingetUnchanged("install", 0x8A150061) ||
		!wingetUnchanged("install", 0x8A15010D) || wingetUnchanged("upgrade", 0x8A150061) ||
		wingetUnchanged("install", 0x8A15002B) || wingetUnchanged("install", 1) {
		t.Fatal("WinGet 退出码判断错误")
	}
}
