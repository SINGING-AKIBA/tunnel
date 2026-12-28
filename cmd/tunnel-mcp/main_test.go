package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"tunnel/internal/diagnostics"
)

func TestStdio(t *testing.T) {
	if path := os.Getenv("TUNNEL_MCP_TEST_CHILD"); path != "" {
		if err := newServer(path).Run(context.Background(), &mcp.StdioTransport{}); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	var session diagnostics.Session
	dev, err := session.Start(0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Stop()
	path := filepath.Join(t.TempDir(), "devices.json")
	b, err := json.Marshal(devices{"test": dev})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStdio$")
	cmd.Env = append(os.Environ(), "TUNNEL_MCP_TEST_CHILD="+path)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	conn, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	listing, err := conn.ListTools(ctx, nil)
	if err != nil || len(listing.Tools) != len(diagnostics.Tasks)+1 {
		t.Fatalf("工具列表 %v %v", listing, err)
	}
	for _, tool := range listing.Tools {
		if _, ok := diagnostics.Tasks[tool.Name]; !ok && tool.Name != "list_devices" {
			t.Fatalf("本机配对暴露了未授权的工具 %s", tool.Name)
		}
		args := map[string]any{}
		if tool.Name != "list_devices" {
			args["device"] = "test"
		}
		res, err := conn.CallTool(ctx, &mcp.CallToolParams{Name: tool.Name, Arguments: args})
		if err != nil || res.IsError || len(res.Content) == 0 {
			t.Fatalf("%s 调用失败 %v", tool.Name, err)
		}
		data, _ := json.Marshal(res)
		if strings.Contains(string(data), dev.Token) {
			t.Fatal("工具返回了配对令牌")
		}
	}
	for _, args := range []map[string]any{{"device": "unknown"}, {"device": "test", "command": "other"}} {
		res, err := conn.CallTool(ctx, &mcp.CallToolParams{Name: "get_system_info", Arguments: args})
		if err == nil && !res.IsError {
			t.Fatal("接受了非法输入")
		}
	}
	session.Stop()
	res, err := conn.CallTool(ctx, &mcp.CallToolParams{Name: "get_system_info", Arguments: map[string]any{"device": "test"}})
	if err == nil && !res.IsError {
		t.Fatal("撤销后仍可访问")
	}
}
