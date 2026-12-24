package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	if err := installFiles(dir, units, strings.NewReader("first")); err != nil {
		t.Fatal(err)
	}
	verify(unit, strings.ReplaceAll(deploy.ServerUnit, "\r\n", "\n"), 0644)
	verify(exe, "first", 0755)
	if !strings.Contains(deploy.ServerUnit, "ExecStart="+serverDir+"/tunnel-server -c "+serverDir+"/server.json") {
		t.Fatal("installed service and binary paths differ")
	}
	if err := os.WriteFile(unit, []byte("custom"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := installFiles(dir, units, iotest.ErrReader(errors.New("interrupted"))); err == nil {
		t.Fatal("expected copy failure")
	}
	verify(exe, "first", 0755)
	if err := installFiles(dir, units, strings.NewReader("second")); err != nil {
		t.Fatal(err)
	}
	verify(exe, "second", 0755)
	verify(unit, "custom", 0644)
	verify(cfg, "original", 0600)
}
