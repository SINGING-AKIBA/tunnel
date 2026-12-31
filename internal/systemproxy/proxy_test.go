package systemproxy

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type fake struct {
	current       settings
	failRead      bool
	failWrite     bool
	failUndo      bool
	reads, writes int
}

func (f *fake) read(string) (settings, error) {
	f.reads++
	if f.failRead {
		return nil, errSettings
	}
	return maps.Clone(f.current), nil
}
func (f *fake) active(s settings) bool { return s["mode"] != "off" }
func (f *fake) plan(before settings, mode, target string) (settings, error) {
	return settings{"mode": mode, "target": target}, nil
}
func (f *fake) write(_, s settings) error {
	f.writes++
	if f.failUndo && f.writes > 1 {
		return errSettings
	}
	f.current = maps.Clone(s)
	if f.failWrite && f.writes == 1 {
		return errSettings
	}
	return nil
}

func TestTarget(t *testing.T) {
	for _, target := range []string{"localhost:10808", "127.0.0.1:0", "127.0.0.1:01", "0.0.0.0:10808", "1.1.1.1:80", "127.0.0.1:80;localhost", "127.0.0.1:8765\n"} {
		if validTarget("auto", target) {
			t.Fatal(target)
		}
	}
	for _, target := range []string{"http://127.0.0.1:11809/p?q=key", "https://127.0.0.1:11809/proxy", "http://user:pass@127.0.0.1:80/data", "http://127.0.0.1/pac", "http://127.0.0.1:5000/pac#flag", "file:///etc/pac", "http://example.org:80/pac"} {
		if validTarget("pac", target) {
			t.Fatal(target)
		}
	}
	if !validTarget("auto", "127.0.0.1:11809") || !validTarget("pac", "http://127.0.0.1:11809/proxy.pac") || validTarget("unset", "127.0.0.1:80") {
		t.Fatal("target validation")
	}
}

func TestTemporaryTakeover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recover")
	original := settings{"mode": "pac", "target": "private-original"}
	f := &fake{current: maps.Clone(original)}
	if _, err := apply(f, path, "auto", "127.0.0.1:11809", false); !errors.Is(err, ErrConflict) || f.writes != 0 {
		t.Fatalf("conflict: %v", err)
	}
	stop, err := apply(f, path, "auto", "127.0.0.1:11809", true)
	if err != nil {
		t.Fatal(err)
	}
	if f.current["target"] != "127.0.0.1:11809" {
		t.Fatal("target")
	}
	if err = recoverFile(f, path); !errors.Is(err, errBusy) || f.writes != 1 {
		t.Fatalf("live lock: %v", err)
	}
	if _, err = apply(f, path, "pac", "http://127.0.0.1:11808/proxy.pac", true); !errors.Is(err, errBusy) {
		t.Fatalf("double apply: %v", err)
	}
	if err = stop(); err != nil || !maps.Equal(f.current, original) {
		t.Fatalf("restore: %v", err)
	}
	if err = stop(); err != nil || f.writes != 2 {
		t.Fatalf("repeat restore: %v", err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("stale file")
	}
}

func TestExternalChangesWin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recover")
	f := &fake{current: settings{"mode": "off"}}
	stop, err := apply(f, path, "pac", "http://127.0.0.1:7890/proxy.pac", false)
	if err != nil {
		t.Fatal(err)
	}
	f.current = settings{"mode": "auto", "target": "other"}
	if err = stop(); err != nil || f.writes != 1 || f.current["target"] != "other" {
		t.Fatalf("external changes: %v", err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("stale file")
	}
}

func TestHandleWriteFailure(t *testing.T) {
	for _, failUndo := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "recover")
		f := &fake{current: settings{"mode": "off"}, failWrite: true, failUndo: failUndo}
		stop, err := apply(f, path, "auto", "127.0.0.1:11809", false)
		if err == nil || (stop != nil) != failUndo {
			t.Fatalf("rollback=%t, error=%v", failUndo, err)
		}
		if failUndo {
			if _, err = os.Stat(path); err != nil {
				t.Fatal(err)
			}
			f.failUndo = false
			if err = stop(); err != nil {
				t.Fatal(err)
			}
		}
		if f.current["mode"] != "off" {
			t.Fatal("did not restore")
		}
		if _, err = os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("stale backup")
		}
	}
}

func TestRecoverFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recover")
	f := &fake{current: settings{"mode": "off"}}
	if err := recoverFile(f, path); err != nil || f.reads != 0 {
		t.Fatal(err)
	}
	// 模拟异常退出后备份文件存在但进程锁已释放。
	raw, err := json.Marshal(backup{1, runtime.GOOS, "auto", "127.0.0.1:11809", f.current})
	if err != nil {
		t.Fatal(err)
	}
	data, err := protect(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.current, _ = f.plan(f.current, "auto", "127.0.0.1:11809")
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	f.failRead = true
	if err = recoverFile(f, path); err == nil {
		t.Fatal("expected read error")
	}
	f.failRead = false
	if err = recoverFile(f, path); err != nil || f.current["mode"] != "off" {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = recoverFile(f, path); !errors.Is(err, errSnapshot) {
		t.Fatal(err)
	}
	if _, err = apply(f, path, "auto", "127.0.0.1:11809", false); !errors.Is(err, errBusy) {
		t.Fatal(err)
	}
}
