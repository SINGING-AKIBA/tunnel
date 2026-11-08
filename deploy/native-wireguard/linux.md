# Linux native WireGuard package

The Linux package uses the kernel WireGuard backend. The service and client need the WireGuard kernel module, CAP_NET_ADMIN, and the routing/NAT/DNS permissions described in the deployment guide.

Run the privileged integration test before treating the package as accepted:
TUNNEL_REQUIRE_WIREGUARD=1 go test ./test/integration -run '^TestLinuxWireGuardVPNBackend$' -count=1 -v.
