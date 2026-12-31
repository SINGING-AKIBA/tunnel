# macOS native WireGuard client

The application proxy runs WireGuard in userspace. It requires no administrator rights, virtual adapter or route changes. Global IPv4 is unavailable on macOS.

## First launch

1. Extract the complete `tunnel-darwin-arm64.tar.gz` package.
2. In Terminal, enter `cd tunnel-darwin-arm64` from the parent folder and run `./tunnel-client -desktop`. If you have the separate `TunnelClient-macos-arm64.app` bundle, open it directly.
3. The client opens its local dashboard in the signed-in user's browser. If prompted, use the credentials in `~/Library/Application Support/TunnelClient/dashboard-access.txt`.
4. Choose “让应用走代理” and enter the server address, TCP control port and one-time invitation. After the handshake, set SOCKS5 or the HTTP proxy (HTTP and HTTPS CONNECT) in the application. Both use TCP. Keep the two ports or choose the same free port to share one listener.

For applications following system settings, you can choose automatic proxy setup or PAC before connecting. These features use the macOS system tools `scutil` and `osascript` and require permission to change the current network service’s proxy settings. Confirm takeover of any existing proxy for this connection. Disconnect restores the prior settings unless another program has changed them. If unavailable, select manual setup. See `使用说明.txt` for domain suffix, IPv4 and CIDR direct rules.

## Desktop launchers

Double-click `run-client-macos.command` to launch as the signed-in user. Quit from the dashboard or use `stop-client-macos.command` from the same folder. Keep the local dashboard bound to loopback and protect the access file.

## Validation

Before distribution, verify signing and notarization, user permissions, system proxy restoration, DNS behavior and sleep/wake reconnect on a real Mac.
