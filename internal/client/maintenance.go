package client

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"

	"tunnel/internal/config"
	"tunnel/internal/diagnostics"
)

// 下列选择只从本机面板接收。外部 MCP 不提供创建或修改任务的接口。
type maintenanceChoice struct {
	Kind    string `json:"kind"`
	Manager string `json:"manager,omitempty"`
	Target  string `json:"target"`
}

type mappingOption struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

type maintenanceOptions struct {
	MaxTasks int              `json:"maxTasks"`
	Managers []packageManager `json:"managers"`
	Mappings []mappingOption  `json:"mappings"`
}

func mappingOptions(cfg config.ClientConfig, panel int) []mappingOption {
	if cfg.WireGuardOnly || validateProxies(cfg.Proxies) != nil {
		return nil
	}
	// 与「分享服务」一致，避开本机面板、默认诊断端口以及实际生效的应用代理端口。
	blocked := map[int]bool{panel: true, cfg.DashboardPort: true, 17441: true}
	socks, httpProxy := wireGuardProxyAddresses(cfg)
	for _, addr := range []string{socks, httpProxy} {
		if _, port, err := net.SplitHostPort(addr); err == nil {
			n, _ := strconv.Atoi(port)
			blocked[n] = true
		}
	}
	var options []mappingOption
	for _, p := range cfg.Proxies {
		if (p.LocalIP != "" && p.LocalIP != "127.0.0.1" && p.LocalIP != "::1") || blocked[p.LocalPort] ||
			p.Group != "" || strings.HasPrefix(p.AppProtocol, "ftp-") || !diagnostics.ValidDisplayName(p.Name) {
			continue
		}
		action := "enable_mapping"
		if p.Enabled {
			action = "disable_mapping"
		}
		public := p.CustomDomain
		if public == "" {
			public = p.SubDomain
		}
		if public == "" && p.RemotePort > 0 {
			public = strconv.Itoa(p.RemotePort)
		}
		if public == "" {
			public = "自动分配"
		}
		host := p.LocalIP
		if host == "" {
			host = "127.0.0.1"
		}
		description := strings.ToUpper(p.Type) + " · " + net.JoinHostPort(host, strconv.Itoa(p.LocalPort)) + " → " + public
		// 面板看到的配置快照必须与实际提交和执行时一致，不允许借同名映射换目标。
		data, _ := json.Marshal([]any{cfg.ServerAddr, cfg.ServerPort, cfg.WireGuardServerFingerprint, p})
		options = append(options, mappingOption{diagnostics.GrantHash(string(data)), p.Name, action, description})
	}
	return options
}

func (c *Client) maintenanceOptions(panel int) maintenanceOptions {
	return maintenanceOptions{MaxTasks: diagnostics.MaxLocalTasks, Managers: localManagers(), Mappings: mappingOptions(c.Config(), panel)}
}

func (c *Client) buildMaintenance(policy diagnostics.Policy, choices []maintenanceChoice, confirmed bool, panel int) ([]diagnostics.LocalTask, error) {
	if !policy.AllowMaintenance && len(choices) == 0 && !confirmed {
		return nil, nil
	}
	if !confirmed || !policy.AllowMaintenance || policy.Duration == diagnostics.Permanent ||
		len(choices) == 0 || len(choices) > diagnostics.MaxLocalTasks {
		return nil, errors.New("运维需要临时授权，并在本机确认 1 至 16 项任务")
	}
	options := c.maintenanceOptions(panel)
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	seen := map[string]bool{}
	var software, mappings []diagnostics.LocalTask
	for _, choice := range choices {
		key := choice.Manager + "/" + strings.ToLower(choice.Target)
		if seen[key] {
			return nil, errors.New("同一目标只能选择一项操作")
		}
		seen[key] = true
		switch choice.Kind {
		case "install", "upgrade", "check":
			task, err := packageTask(options.Managers, choice.Manager, choice.Kind, choice.Target)
			if err != nil {
				return nil, err
			}
			software = append(software, task)
		case "enable_mapping", "disable_mapping":
			if choice.Manager != "" {
				return nil, errors.New("映射不接受软件参数")
			}
			entry, ok := findMapping(options.Mappings, choice.Target, choice.Kind)
			if !ok {
				return nil, errors.New("映射已变化或不可授权，请刷新后重选")
			}
			mappings = append(mappings, diagnostics.LocalTask{
				Kind: entry.Kind, Target: entry.Name, Run: func(ctx context.Context) (string, error) {
					return c.switchLocalMapping(ctx, conn, entry, panel)
				},
			})
		default:
			return nil, errors.New("不支持此运维操作")
		}
	}
	return append(software, mappings...), nil
}

func findMapping(options []mappingOption, key, kind string) (mappingOption, bool) {
	for _, opt := range options {
		if opt.Key == key && opt.Kind == kind {
			return opt, true
		}
	}
	return mappingOption{}, false
}
