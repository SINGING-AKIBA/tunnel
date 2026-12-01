#!/bin/bash
set -euo pipefail

data_dir="$HOME/Library/Application Support/TunnelClient"
osascript - "$data_dir" <<'APPLESCRIPT'
on run argv
	set dataPath to quoted form of (item 1 of argv)
	set pidPath to quoted form of ((item 1 of argv) & "/tunnel-client.pid")
	set shellCommand to "if [ -f " & pidPath & " ]; then kill $(cat " & pidPath & ") 2>/dev/null || true; rm -f " & pidPath & "; fi"
	do shell script shellCommand with administrator privileges
end run
APPLESCRIPT
