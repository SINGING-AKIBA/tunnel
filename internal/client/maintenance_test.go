package client

import (
	"context"
	"net"
	"testing"
	"time"

	"tunnel/internal/config"
	"tunnel/internal/diagnostics"
	"tunnel/internal/msg"
)

func TestMaintenanceBoundToLocalApproval(t *testing.T) {
	c := newDiagnosticTestClient(t)
	cfg := c.Config()
	cfg.WireGuardProxyHTTPAddr = ""
	cfg.WireGuardProxySOCKS5Addr = ""
	cfg.Proxies = []*msg.ProxyConf{
		{Name: "前台", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 8080},
		{Name: "后台", Type: "https", LocalIP: "127.0.0.1", LocalPort: 8443, CustomDomain: "web.test", Enabled: true},
		{Name: "管理", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: cfg.DashboardPort},
		{Name: "应用代理", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 10808},
		{Name: "默认 HTTP 代理", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 10809},
		{Name: "诊断", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 17441},
		{Name: "局域网", Type: "tcp", LocalIP: "192.168.1.3", LocalPort: 8080},
		{Name: "组", Type: "tcp", Group: "ftp", LocalPort: 21},
	}
	if err := c.store.Set(cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.resolveTarget("前台"); err == nil {
		t.Fatal("未启用的映射仍可接收工作连接")
	}
	options := c.maintenanceOptions(cfg.DashboardPort)
	if len(options.Mappings) != 2 || options.Mappings[0].Name != "前台" || options.Mappings[1].Kind != "disable_mapping" {
		t.Fatalf("可授权映射不正确 %v", options.Mappings)
	}
	p := diagnostics.Policy{Duration: "15m", AllowMaintenance: true}
	change := maintenanceChoice{Kind: "enable_mapping", Target: options.Mappings[0].Key}
	for _, choices := range [][]maintenanceChoice{nil, {change, change}, {{Kind: "enable_mapping", Target: "前台"}}, {{Kind: "disable_mapping", Target: change.Target}}, {{Kind: "run", Target: "app"}}} {
		if _, err := c.buildMaintenance(p, choices, true, cfg.DashboardPort); err == nil {
			t.Fatal("接受了未知、重复或不匹配的操作")
		}
	}
	if _, err := c.buildMaintenance(p, []maintenanceChoice{change}, false, cfg.DashboardPort); err == nil {
		t.Fatal("本机未确认运维清单")
	}
	tasks, err := c.buildMaintenance(p, []maintenanceChoice{change}, true, cfg.DashboardPort)
	if err != nil || len(tasks) != 1 || tasks[0].Target != "前台" {
		t.Fatal("本机选择未生效", err)
	}
	if err := c.store.Update(func(v *config.ClientConfig) { v.Proxies[0].LocalPort = 8090 }); err != nil {
		t.Fatal(err)
	}
	if _, err := c.buildMaintenance(p, []maintenanceChoice{change}, true, cfg.DashboardPort); err == nil {
		t.Fatal("同名不同端口沿用旧选择")
	}
	if _, err := tasks[0].Run(t.Context()); err == nil || c.Config().Proxies[0].Enabled {
		t.Fatal("授权后替换映射仍可启用")
	}
	if err := c.store.Update(func(v *config.ClientConfig) { v.WireGuardOnly = true }); err != nil {
		t.Fatal(err)
	}
	if len(c.maintenanceOptions(cfg.DashboardPort).Mappings) != 0 {
		t.Fatal("VPN 专用设备有发布权限")
	}
}

func TestMaintenanceMappingCommitsOnlyMatchingAcknowledgement(t *testing.T) {
	for _, mode := range []string{"成功", "等待时改端口", "等待时撤销"} {
		t.Run(mode, func(t *testing.T) {
			c := newDiagnosticTestClient(t)
			cfg := c.Config()
			cfg.Proxies = []*msg.ProxyConf{{Name: "本机网页", Type: "tcp", LocalPort: 8080}}
			if err := c.store.Set(cfg); err != nil {
				t.Fatal(err)
			}
			opt := c.maintenanceOptions(cfg.DashboardPort).Mappings[0]
			local, remote := net.Pipe()
			defer remote.Close()
			c.conn = local
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := c.switchLocalMapping(ctx, local, opt, cfg.DashboardPort)
				done <- err
			}()
			_ = remote.SetReadDeadline(time.Now().Add(5 * time.Second))
			request, err := msg.ReadMsg(remote)
			if err != nil || request.ProxyChangeID == "" || request.ProxyName != opt.Name || request.Type != msg.TypeNewProxy {
				t.Fatalf("映射请求不完整 %v", err)
			}
			ack := msg.Message{Type: msg.TypeNewProxyResp, ProxyName: opt.Name, ProxyChangeID: request.ProxyChangeID, RemoteAddr: "127.0.0.1:41001"}
			wrong := ack
			wrong.Error = "不匹配的回执"
			c.receiveMappingChange(remote, &wrong)
			wrong.ProxyName = "其他映射"
			c.receiveMappingChange(local, &wrong)
			wrong.ProxyName, wrong.ProxyChangeID = opt.Name, "旧请求"
			c.receiveMappingChange(local, &wrong)
			if c.Config().Proxies[0].Enabled {
				t.Fatal("收到正确回执前就写入配置")
			}
			switch mode {
			case "等待时改端口":
				if err := c.store.Update(func(v *config.ClientConfig) { v.Proxies[0].LocalPort++ }); err != nil {
					t.Fatal(err)
				}
			case "等待时撤销":
				cancel()
			}
			c.receiveMappingChange(local, &ack)
			err = <-done
			p := c.Config().Proxies[0]
			want := mode == "成功"
			if (err == nil) != want || p.Enabled != want || (mode == "等待时改端口" && p.LocalPort != 8081) {
				t.Fatalf("提交结果异常 enabled=%v port=%d err=%v", p.Enabled, p.LocalPort, err)
			}
			if want {
				if status := c.ProxyStatuses(); len(status) != 1 || !status[0].Online || status[0].RemoteAddr != ack.RemoteAddr {
					t.Fatal("未记录服务端分配的端口")
				}
			}
		})
	}
}
