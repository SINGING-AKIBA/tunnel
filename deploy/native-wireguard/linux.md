# Linux native WireGuard package

The application proxy runs WireGuard in userspace. It requires no kernel WireGuard interface, elevated permissions or file capabilities.

## Start as a normal desktop user

Extract `tunnel-linux-amd64.tar.gz`, then run the client as the signed-in user in a desktop session.

```bash
cd tunnel-linux-amd64
./tunnel-client -desktop
```

The default configuration and private key are stored under `~/.config/TunnelClient/`. Set `TUNNEL_HOME` to override the data directory. The bundled capability installer is optional for legacy deployments. Skip it for the application proxy.

## Ordinary WireGuard VPN user

Choose “让应用走代理” and enter the server address, TCP control port and one-time invitation. For manual mode, wait for the handshake, then configure SOCKS5 or an HTTP proxy supporting HTTP and HTTPS CONNECT in the application. Both use TCP. You can keep two ports or assign the same free port to both protocols. See `使用说明.txt` for domain suffix, IPv4 and CIDR direct rules.

Automatic settings and PAC require a GNOME session with D-Bus, `/usr/bin/gsettings` and `/usr/bin/dconf`. Replacing another proxy requires confirmation for this connection. Disconnect restores the prior settings unless another program has changed them. Use manual mode on other desktops. Reserve the server-wide access token for trusted publishing devices.

Global IPv4 requires root and the kernel WireGuard backend. On trusted networks you can allow direct outbound access to private LAN IPv4 ranges. Custom application proxy rules apply only to the application proxy.

## Run as a service (reverse-tunnel mode)

The following systemd example is for the existing reverse-tunnel/port-mapping client, which still authenticates with the server-wide token. It is not the ordinary WireGuard VPN onboarding flow described above.

```bash
sudo useradd --system --home /var/lib/tunnel --create-home --shell /usr/sbin/nologin tunnel
sudo install -D -m 0755 tunnel-client /usr/local/bin/tunnel-client
sudo install -D -m 0644 tunnel-client.service /etc/systemd/system/tunnel-client.service
sudo -u tunnel /usr/local/bin/tunnel-client -gen-config -c /var/lib/tunnel/client.json
# Edit /var/lib/tunnel/client.json with serverAddr, serverPort and token.
sudo systemctl daemon-reload
sudo systemctl enable --now tunnel-client
```

The supplied systemd unit runs as the dedicated `tunnel` user and grants only `CAP_NET_ADMIN` through ambient capabilities. The local dashboard listens on loopback.

## Validation

Run the privileged integration test before treating the package as accepted:

```bash
TUNNEL_REQUIRE_WIREGUARD=1 go test ./test/integration -run '^TestLinuxWireGuardVPNBackend$' -count=1 -v
```
