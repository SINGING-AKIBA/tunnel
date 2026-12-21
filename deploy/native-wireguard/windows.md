# Windows native WireGuard client

The Windows client uses the official Wintun TUN driver. The release package contains the pinned `wintun.dll` beside `tunnel-client.exe`; users do not need to download or copy the DLL manually.

## First launch

1. Extract the complete `tunnel-windows-amd64.zip` package to a user-writable folder.
2. For VPN, exit any running client and double-click `run-client-as-admin.cmd`. Approve UAC to create the VPN adapter. To share a service without VPN, open `tunnel-client.exe` and choose “分享本机服务”.
3. The client opens the local dashboard. If asked to log in, find the URL and credentials in `%APPDATA%\TunnelClient\dashboard-access.txt`.
4. Choose “让应用走代理”. Enter the server address, TCP control port and one-time invitation. The QR code contains only the invitation. After a successful handshake, copy one of the displayed addresses into your application's proxy settings. See `使用说明.txt` for both workflows.

Configuration, logs and private key are stored in the current user's %APPDATA%\TunnelClient\ directory. The package is portable; it does not write configuration beside the executable.

## Runtime dependency

- Wintun version: `0.14.1`
- Upstream archive: `https://www.wintun.net/builds/wintun-0.14.1.zip`
- Pinned archive SHA-256: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
- License: GPL-2.0-only; the package includes `WINTUN-COPYING` and a notice.

The packaging script verifies the upstream archive checksum before extracting the DLL. If Wintun is unavailable or the checksum differs, packaging fails closed.

## Notes

- Do not launch the VPN client without elevation; Windows will deny creation of the Wintun adapter.
- Do not copy only the EXE. Keep `wintun.dll` beside it.
- The current package targets Windows amd64. Windows ARM64 packaging and native runtime validation remain separate acceptance work.
