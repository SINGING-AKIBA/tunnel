#!/bin/sh
# Run only in a disposable Linux container with --network=none --cap-add=NET_ADMIN.
set -eu
test -e /.dockerenv
test -z "$(ip -o link show up | grep -v '^[0-9]*: lo:' || true)"
test -z "$(ip route show default)"
test ! -S /run/dbus/system_bus_socket
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1

mkdir -p /run/dbus
dbus-uuidgen --ensure
dbus-daemon --system --fork
ip link add eth0 type dummy
ip link add wg-tunnel-srv type dummy
ip link set eth0 up
ip link set wg-tunnel-srv up
firewalld --nofork --nopid >/tmp/firewalld.log 2>&1 &
pid=$!
trap 'cat /tmp/firewalld.log' EXIT
for i in $(seq 1 30); do
    kill -0 "$pid"
    if firewall-cmd --state >/dev/null 2>&1; then break; fi
    sleep 0.5
done
firewall-cmd --version
firewall-cmd --permanent --zone=public --add-interface=eth0
firewall-cmd --reload
TUNNEL_FIREWALLD_CONTAINER_TEST=1 ./egress.test -test.run='^TestFirewalldLinux$' -test.v -test.timeout=180s
trap - EXIT
