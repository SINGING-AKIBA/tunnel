package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tunnel/internal/config"
)

func TestFirewalldScope(t *testing.T) {
	p, err := makeEgressPolicy(testEgressConfig(), "443,80", "8443", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	z, n := fwNames(p)
	zones, err := parseFWObjects("public (active)\n  interfaces: eth0\n  sources:\n")
	if err != nil {
		t.Fatal(err)
	}
	s := fwSnapshot{zones, fwObjects{}, "public"}
	empty := config.WireGuardEgressPolicy{}
	fresh, err := s.binding(p, empty)
	if err != nil || !fresh.FirewalldOwnZone || fresh.FirewalldIn != z || fresh.FirewalldOut != "public" {
		t.Fatal(fresh, err)
	}
	xml := fwPolicyXML(fresh)
	if strings.Count(xml, `<source address="10.240.1.0/24"/>`) != len(excludedEgressIPv4)+5 ||
		strings.Count(xml, `<destination address="1.1.1.1"/><port port="53"`) != 2 ||
		!strings.Contains(xml, `<destination address="169.254.0.0/16"/><reject/>`) ||
		!strings.Contains(xml, `<port port="8443" protocol="udp"/><accept/>`) {
		t.Fatal(xml)
	}
	zones[z] = []string{"interfaces:"}
	if _, err = s.binding(p, empty); err == nil {
		t.Fatal("unbound zone collision")
	}
	delete(zones, z)
	zones["tunnelwg"] = []string{"interfaces: wg-tunnel-srv"}
	manual, err := s.binding(p, empty)
	if err != nil || manual.FirewalldOwnZone || manual.FirewalldIn != "tunnelwg" {
		t.Fatal(manual, err)
	}
	s.Policies[n] = []string{"managed"}
	if _, err = s.binding(p, empty); err == nil {
		t.Fatal("foreign policy collision")
	}
	manual.FirewalldDigest = s.digest(manual)
	if _, err = s.binding(p, manual); err != nil {
		t.Fatal(err)
	}
	s.Policies[n] = []string{"changed"}
	if _, err = s.binding(p, manual); err == nil {
		t.Fatal("overwrote external changes")
	}
	delete(s.Policies, n)
	zones["tunnelwg"] = []string{"interfaces: wg-tunnel-srv eth1"}
	if _, err = s.binding(p, empty); err == nil {
		t.Fatal("shared zone")
	}
	if !hasFirewalldForward([]byte(`{"nftables":[{"chain":{"table":"firewalld","hook":"forward","policy":"accept"}}]}`)) {
		t.Fatal("missed firewalld forward hook")
	}
}

func TestFirewalldRollback(t *testing.T) {
	p := testEgressPolicy(t)
	z, n := fwNames(p)
	p.FirewalldIn, p.FirewalldOut, p.FirewalldOwnZone = z, "public", true
	var ops []string
	fw := &firewalldBackend{run: func(_ context.Context, args ...string) (string, error) {
		op, file, _ := strings.Cut(args[len(args)-1], "=")
		ops = append(ops, op)
		if strings.HasPrefix(op, "--new-") {
			data, err := os.ReadFile(file)
			if err != nil || (op == "--new-policy-from-file" && string(data) != fwPolicyXML(p)) {
				t.Fatal(err)
			}
		}
		if op == "--check-config" {
			return "", errors.New("invalid")
		}
		if op == "--delete-policy" && file != n || op == "--delete-zone" && file != z {
			t.Fatal(file)
		}
		return "", nil
	}}
	if err := fw.update(context.Background(), config.WireGuardEgressPolicy{}, p, false, nil); err == nil ||
		strings.Join(ops, ",") != "--new-zone-from-file,--new-policy-from-file,--check-config,--delete-policy,--delete-zone" {
		t.Fatal(ops, err)
	}
}

// Only tools/ci/firewalld-egress.sh enables this in a disposable, offline container.
func TestFirewalldLinux(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("TUNNEL_FIREWALLD_CONTAINER_TEST") != "1" {
		t.Skip("isolated firewalld container only")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal(err)
	}
	cfg := testEgressConfig()
	store, err := config.NewStore(filepath.Join(t.TempDir(), "server.json"), func() config.ServerConfig { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: store}
	post := func(req egressRequest, want int) egressPlan {
		t.Helper()
		data, _ := json.Marshal(req)
		r := httptest.NewRequest("POST", "/api/wireguard/egress-ports", bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Tunnel-Firewall-Action", "1")
		w := httptest.NewRecorder()
		s.handleWireGuardEgress(w, r)
		if w.Code != want {
			t.Fatalf("%s: HTTP %d %s", req.Action, w.Code, w.Body.String())
		}
		var plan egressPlan
		if err := json.Unmarshal(w.Body.Bytes(), &plan); err != nil {
			t.Fatal(err)
		}
		return plan
	}
	cmd := func(args ...string) string {
		t.Helper()
		out, err := firewallCmd(context.Background(), args...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, manual := range []bool{false, true} {
		if manual {
			cmd("--permanent", "--new-zone=tunnelwg")
			cmd("--permanent", "--zone=tunnelwg", "--add-interface=wg-tunnel-srv")
			cmd("--permanent", "--new-policy=tunnelWeb")
			cmd("--permanent", "--policy=tunnelWeb", "--add-ingress-zone=tunnelwg")
			cmd("--permanent", "--policy=tunnelWeb", "--add-egress-zone=public")
			cmd("--permanent", "--policy=tunnelWeb", "--add-rich-rule=rule family=ipv4 source address=10.240.1.2/32 port port=443 protocol=tcp accept")
			cmd("--reload")
		}
		before := cmd("--list-all-policies")
		dns := "1.1.1.1,1.0.0.1"
		req := egressRequest{Action: "preview", TCP: "80,443", DNS: &dns}
		plan := post(req, 200)
		if plan.Backend != "firewalld" || plan.Policy.FirewalldOwnZone == manual || cmd("--list-all-policies") != before {
			t.Fatal("preview", plan)
		}
		req.Action = "apply"
		req.Confirmation = plan.Confirmation
		changed := req
		changed.TCP = "22"
		post(changed, 409)
		post(req, 200)
		if err := store.Load(); err != nil {
			t.Fatal(err)
		}
		saved, err := savedEgressPolicy(store.Get())
		if err != nil || saved.FirewalldDigest == "" {
			t.Fatal(saved, err)
		}
		cmd("--reload")
		s.reconcileWireGuardEgress(true)
		s.egress.lastApplied = config.WireGuardEgressPolicy{}
		s.reconcileWireGuardEgress(false)
		if s.egress.lastApplied != saved || !strings.Contains(cmd("--get-active-policies"), plan.Parent) {
			t.Fatal("inactive after restart")
		}
		rules, err := exec.Command("nft", "list", "table", "inet", "firewalld").Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range []string{"tcp dport 80", "tcp dport 443", "udp dport 53", "tcp dport 53"} {
			found := false
			for _, line := range strings.Split(string(rules), "\n") {
				if strings.Contains(line, "10.240.1.0/24") && strings.Contains(line, match) && strings.Contains(line, "accept") && (!strings.HasSuffix(match, " 53") || strings.Contains(line, "1.1.1.1")) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing scoped %s", match)
			}
		}
		req.Action = "preview"
		req.TCP = "443"
		req.Confirmation = post(req, 200).Confirmation
		req.Action = "apply"
		post(req, 200)
		revoke := post(egressRequest{Action: "preview-revoke"}, 200)
		post(egressRequest{Action: "revoke", Confirmation: revoke.Confirmation}, 200)
		if cmd("--list-all-policies") != before || strings.Contains(cmd("--get-zones"), plan.Policy.FirewalldIn) != manual || store.Get().WireGuardEgress.WireGuard != "" {
			t.Fatal("revoke changed unrelated rules")
		}
	}
}
