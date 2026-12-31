package systemproxy

import "testing"

func TestMacPlan(t *testing.T) {
	d := mac{}
	saved := settings{"scope": "6C28CF77-6530-4F17-AFC0-709DB80C9A4A", "SOCKSEnable": "1"}
	dest, err := d.plan(saved, "auto", "127.0.0.1:11809")
	if err != nil || !d.active(saved) || dest["scope"] != saved["scope"] || dest["HTTPPort"] != "11809" || dest["HTTPSProxy"] != `"127.0.0.1"` || dest["SOCKSEnable"] != "0" || saved["SOCKSEnable"] != "1" {
		t.Fatal(err, dest)
	}
	dest, err = d.plan(saved, "pac", "http://127.0.0.1:11809/pac")
	if err != nil || dest["ProxyAutoConfigEnable"] != "1" || dest["ProxyAutoConfigURLString"] != `"http://127.0.0.1:11809/pac"` {
		t.Fatal(err, dest)
	}
}
