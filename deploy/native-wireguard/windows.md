# Windows native WireGuard client

The default application proxy runs WireGuard in userspace with no administrator rights or virtual adapter. The global IPv4 preview requires elevation and the bundled `wintun.dll` beside `tunnel-client.exe`.

## First launch

1. Extract the complete `tunnel-windows-amd64.zip` package to a user-writable folder.
2. Exit any running client and double-click `tunnel-client.exe` in the extracted `tunnel-windows-amd64` folder. To share a service, choose “分享本机服务”.
3. The client opens the local dashboard. If asked to log in, find the URL and credentials in `%APPDATA%\TunnelClient\dashboard-access.txt`.
4. Choose “让应用走代理”. Enter the server address and TCP control port. Supply a one-time invitation on first registration only. The QR code contains only the invitation. Leave the invitation blank when reconnecting an enrolled device.
5. Keep the application proxy selected. For manual setup, wait for the handshake, then copy the displayed SOCKS5 address (default `127.0.0.1:10808`) or HTTP proxy address (default `127.0.0.1:10809`, supporting HTTP and HTTPS via CONNECT) into the application. Set both ports to the same free number for a mixed listener. Only TCP connections sent to the proxy use this mode. Applications may perform their own DNS lookups or send UDP directly.
6. To use Windows proxy settings, choose “自动设置系统代理” or “PAC 自动分流” before connecting. These affect applications that follow the current user's system settings. Existing proxy or automatic discovery settings require confirmation for this connection. Disconnecting restores the saved settings unless another program changed them. Restarting with the same user and configuration after a crash attempts recovery.
7. Verify egress and traffic counters with a site outside your direct rules. Application proxy rules can match domain suffixes, IPv4 addresses and CIDRs. A suffix like `.cn` only matches domain names.

By default, the current user's `%APPDATA%\TunnelClient\` directory holds configuration, logs and the DPAPI-protected private key. Keep the same Windows account when upgrading or restarting. A different administrator account cannot directly reuse that private key.

## Restart with administrator rights for global IPv4

Select the global mode and look for “以管理员身份重启客户端”. Save any edits first. Accepting the prompt restarts the entire client and temporarily interrupts active shares. Canceling UAC leaves the original client running.

The button requires a Windows account that can elevate its own token and a desktop session using the default configuration. If it is unavailable, use “退出客户端” in the original dashboard before launching `run-client-as-admin.cmd` or running the original executable as administrator. Preserve any custom `-c` and `TUNNEL_HOME` settings. Closing a browser tab leaves the original process running.

## Windows global IPv4 preview

**Use a test machine with local console access. Do not enable this mode over Remote Desktop.** System-wide filtering can interrupt LAN shares, remote administration, other VPNs and incoming connections.

1. Confirm that Wintun is present, the client is elevated and the Base Filtering Engine service is available. Both the TCP control connection and the UDP WireGuard endpoint must use IPv4. The Linux server needs IPv4 forwarding, a working egress route or NAT, and firewall rules allowing the target traffic and DNS.
2. Restore your application's previous proxy settings and disconnect the application proxy. Select “全局代理（IPv4 试用）” and review the confirmation before connecting. The client will try to reconnect on subsequent elevated launches. Global protection starts only after the WireGuard handshake and successful policy installation.
3. Check the active mode, egress address and DNS with an application using no manual proxy. The client applies Wintun routes and DNS, with dynamic Windows Filtering Platform (WFP) rules blocking ordinary traffic outside the tunnel and all non-loopback IPv6. Exceptions include loopback, DHCPv4 and Tunnel's control and WireGuard connections. Other applications connecting directly to those server IPs may be blocked.
4. Select “断开 VPN” before changing networks or ending the test. Verify that local connectivity returns. Normal disconnect and exit undo the session settings. Dynamic WFP rules expire when the process exits. The kill switch does not persist across process exits.

An older configuration containing `global` cannot start the preview automatically until you confirm the mode in the Windows dashboard. Switching back to the application proxy clears the confirmation.

Global mode ignores custom application proxy rules. On trusted networks, “允许直连局域网 IPv4（绕过隧道）” permits direct outbound connections to `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. The exception excludes tunnel networks, tunnel DNS, control and WireGuard endpoints. It does not open inbound ports.

If the handshake succeeds but websites time out, disconnect global mode to restore normal access. In application proxy mode, select “通过 VPN 检测微软 HTTPS” to test the tunnel without changing system traffic. This optional check requests https://www.microsoft.com/ through the tunnel using its DNS settings and skips system proxies. If it fails, verify IPv4 forwarding, NAT or return routing, TCP 443 and DNS on the server. Set “隧道 DNS” to the resolvers allowed by the server. A successful check only confirms access to this test site.

See `使用说明.txt` for the user workflows. The preview still needs physical-device testing for routing, DNS, disconnections and recovery.

## Global IPv4 runtime dependency

- Wintun version: `0.14.1`
- Upstream archive: `https://www.wintun.net/builds/wintun-0.14.1.zip`
- Pinned archive SHA-256: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
- The package includes the upstream Prebuilt Binaries License in `WINTUN-COPYING` and a notice.

The packaging script verifies the upstream archive checksum before extracting the DLL. If Wintun is unavailable or the checksum differs, packaging fails closed.

## Notes

- Keep `wintun.dll` beside the EXE to use the global IPv4 preview.
- The current package targets Windows amd64. Windows ARM64 packaging and native runtime validation remain separate acceptance work.

## Pre-release checks

From the repository in an elevated Windows test environment, set `$env:TUNNEL_TEST_WFP_SCHEMA='1'` in PowerShell and run `go test -count=1 -run '^TestWindowsGlobalWFPFields$' ./internal/wireguard`. This check reads WFP layer metadata without installing filters.

Use an isolated Windows VM with local console access and a test Linux server for the following acceptance checks. Record the build revision, network configuration and baseline connectivity first.

1. Verify the application proxy as a standard user with a domain name, a long TCP transfer and an idle connection. Check system proxy restoration and preservation of external changes. Confirm that canceling elevation leaves existing shares online.
2. Confirm global mode with a dual-stack server name. Verify the IPv4 exit for both TCP and UDP, the chosen DNS servers and non-loopback IPv6 blocking. Check the physical interface for plaintext test traffic and unexpected DNS requests.
3. Interrupt only the test WireGuard server and confirm that traffic cannot fall back to the physical interface. Check recovery after restoring the server. Verify the dashboard remains reachable.
4. Separately test disconnect, normal exit, forced termination and restart. Compare routes, interface DNS, search suffixes, firewall state and LAN connectivity with the baseline after each run. Record failures before releasing.
