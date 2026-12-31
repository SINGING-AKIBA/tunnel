package systemproxy

import (
	"maps"
	"strings"
	"testing"
	"unsafe"
)

func TestWindowsPerConnectionOptions(t *testing.T) {
	// 只验证布局与计划，不接触本机代理。
	list, a := options(connFlagsUI)
	if list.connection != nil || list.count != 4 || list.options != &a[0] || a[0].code != 10 || a[1].code != 2 || a[2].code != 3 || a[3].code != 4 {
		t.Fatal("invalid option list")
	}
	if unsafe.Sizeof(uintptr(0)) == 8 && (list.size != 32 || unsafe.Sizeof(option{}) != 16 || unsafe.Offsetof(option{}.value) != 8) {
		t.Fatal("invalid 64-bit ABI")
	}
	d := wininet{}
	for _, flags := range []string{"3", "5", "9", "15"} {
		before := settings{"flags": flags, "server": "old:1234", "bypass": "<local>", "url": "http://internal/proxy"}
		saved := maps.Clone(before)
		if !d.active(before) {
			t.Fatal(flags)
		}
		after, err := d.plan(before, "auto", "127.0.0.1:11809")
		if err != nil || after["flags"] != "3" || after["server"] != "127.0.0.1:11809" || after["url"] != "" || !strings.Contains(after["bypass"], "localhost") {
			t.Fatal(err, after)
		}
		after, err = d.plan(before, "pac", "http://127.0.0.1:11809/script.pac")
		if err != nil || after["flags"] != "5" || after["server"] != "" || after["url"] != "http://127.0.0.1:11809/script.pac" || !maps.Equal(before, saved) {
			t.Fatal(err, after)
		}
	}
	if d.active(settings{"flags": "1"}) {
		t.Fatal("direct flag")
	}
}
