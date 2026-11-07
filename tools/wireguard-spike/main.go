package main

import (
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"runtime"
)

type capability struct {
	Name     string
	Required bool
	Present  bool
	Evidence string
}

type report struct {
	OS           string
	Arch         string
	Strict       bool
	Capabilities []capability
}

func command(name string) capability {
	path, err := exec.LookPath(name)
	if err != nil {
		return capability{Name: name}
	}
	return capability{Name: name, Present: true, Evidence: path}
}

func file(path string) capability {
	_, err := os.Stat(path)
	return capability{Name: path, Present: err == nil, Evidence: path}
}

func main() {
	strict := flag.Bool("strict", false, "缺少当前平台必需能力时返回非零状态")
	flag.Parse()

	caps := []capability{}
	switch runtime.GOOS {
	case "linux":
		caps = append(caps,
			required(command("wg"), true),
			required(command("ip"), true),
			required(file("/dev/net/tun"), true),
		)
	case "windows":
		caps = append(caps,
			required(command("wg.exe"), false),
			required(command("wireguard.exe"), true),
		)
	case "darwin":
		caps = append(caps,
			required(command("wg"), false),
			required(file("/dev/net/tun"), false),
		)
	default:
		caps = append(caps, capability{Name: "unsupported-platform", Required: true})
	}

	out := report{OS: runtime.GOOS, Arch: runtime.GOARCH, Strict: *strict, Capabilities: caps}
	_ = json.NewEncoder(os.Stdout).Encode(out)

	if *strict {
		for _, cap := range caps {
			if cap.Required && !cap.Present {
				os.Exit(1)
			}
		}
	}
}

func required(capability capability, required bool) capability {
	capability.Required = required
	return capability
}
