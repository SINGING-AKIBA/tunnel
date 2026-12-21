# Linux native WireGuard package

The Linux package uses the kernel WireGuard backend. The client needs `CAP_NET_ADMIN` to create its WireGuard interface and install the server-gateway route.

## Install for a normal desktop user

Install the capability once; the client then runs as the signed-in user without `sudo` on every launch:

```bash
sudo apt-get install -y libcap2-bin
sudo bash ./install-client-linux.sh ./tunnel-client
tunnel-client -desktop
```

The default configuration and private key are stored under `~/.config/TunnelClient/`. Set `TUNNEL_HOME` to override the data directory. After replacing the binary during an upgrade, rerun the installer because Linux clears file capabilities when the executable is replaced.

## Ordinary WireGuard VPN user

Start the desktop client with `tunnel-client -desktop`. Choose “让应用走代理” on the home page and enter the server address, TCP control port and one-time invitation. Once the handshake completes, configure the proxy in your application. The server-wide reverse-tunnel access token is reserved for trusted publishing devices. See `使用说明.txt` for both workflows.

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
