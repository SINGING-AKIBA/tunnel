# macOS native WireGuard client

The macOS client uses the native utun interface and platform route APIs. Creating a utun device and changing system routes requires administrator privileges.

## First launch

1. Extract the complete `tunnel-darwin-arm64.tar.gz` package.
2. Run `bash ./run-client-macos.command`. macOS displays an administrator authorization prompt.
3. The launcher starts the client and opens `http://127.0.0.1:7400` in the signed-in user's browser.
4. Sign in with the local dashboard credentials. Choose “让应用走代理” and enter the server address, TCP control port and one-time invitation. After the handshake, set the proxy in your application. See `使用说明.txt` for both workflows.

The launcher stores runtime data in `~/Library/Application Support/TunnelClient/`. The signed-in user can read `dashboard-access.txt` there to obtain the local dashboard login.

## Security limitation

This is a development/operations launcher, not a hardened macOS VPN app: it runs the whole Tunnel client process with administrator privileges so the current utun and route backend can operate. Keep the local dashboard bound to loopback and protect the generated access file. A production consumer app should replace this with a signed Network Extension or a narrowly scoped privileged helper. That requires Apple Developer signing and Network Extension entitlements.

## Validation

The release build is cross-compiled for macOS arm64. A macOS-hosted runtime acceptance test is still required for utun creation, route restoration, DNS behavior and sleep/wake reconnect before production use.
