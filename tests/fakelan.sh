#!/bin/sh
# Builds a fake LAN inside a throwaway network namespace and runs "$@" in it.
# Run it as `unshare -rnm sh tests/fakelan.sh CMD...`, never on its own: it
# expects a fresh namespace where it is root, so no host interface is touched.
#
#   scan0  192.0.2.1/24, 02:00:00:00:00:01, the interface to scan from
#   br0    a bridge joining scan0 and every fake host
#
# Each fake host is its own network namespace (unshare -n) joined to br0 by a
# veth pair, and the kernel there answers ARP:
#
#   192.0.2.10  00:00:5e:00:53:0a
#   192.0.2.11  00:00:5e:00:53:0b
#   192.0.2.20  52:54:00:12:34:56   (QEMU prefix, from mac-vendor.txt)
#   192.0.2.30  00:00:5e:00:53:1e   and 02:00:00:00:00:1e, two hosts with the
#                                   same address, so one reply is a DUP
#   192.0.2.40  00:00:5e:00:53:28   up, but ignores ARP (arp_ignore=8)
#   192.0.2.50  00:00:5e:00:53:32   also 198.51.100.10 on VLAN 10
#
# The addresses are from the documentation ranges (RFC 5737 and RFC 7042,
# plus locally administered ones). /etc/hosts is replaced inside the mount
# namespace, if there is one, so 192.0.2.10 resolves to host10.test.
set -eu

[ "$(id -u)" = 0 ] || { echo "fakelan.sh: run it inside unshare -rn" >&2; exit 2; }
# A fresh namespace has no interface up. Refuse to run anywhere else.
if ip -o link show up | grep -qv ': lo:'; then
    echo "fakelan.sh: this namespace has interfaces up, refusing" >&2
    exit 2
fi

PIDS=
cleanup() { [ -z "$PIDS" ] || kill $PIDS 2>/dev/null || true; }
trap cleanup EXIT

ip link set lo up
ip link add br0 type bridge
ip link set br0 up
ip link add scan0 type veth peer name scan0p
ip link set scan0p master br0 up
ip link set scan0 address 02:00:00:00:00:01
ip addr add 192.0.2.1/24 dev scan0
ip link set scan0 up

self_ns=$(readlink /proc/self/ns/net)

# host NAME ADDRESS MAC [shell commands to run in the host's namespace]
host() {
    unshare -n sleep 3600 &
    pid=$!
    PIDS="$PIDS $pid"
    while [ "$(readlink /proc/$pid/ns/net 2>/dev/null)" = "$self_ns" ]; do sleep 0.01; done
    ip link add "$1" type veth peer name "$1p"
    ip link set "$1p" master br0 up
    ip link set "$1" netns "$pid"
    nsenter -t "$pid" -n sh -c "
        ip link set lo up
        ip link set $1 address $3
        ip addr add $2/24 dev $1
        ip link set $1 up
        ${4:-}"
}

host h10 192.0.2.10 00:00:5e:00:53:0a
host h11 192.0.2.11 00:00:5e:00:53:0b
host h20 192.0.2.20 52:54:00:12:34:56
host h30 192.0.2.30 00:00:5e:00:53:1e
host h31 192.0.2.30 02:00:00:00:00:1e
host h40 192.0.2.40 00:00:5e:00:53:28 "echo 8 > /proc/sys/net/ipv4/conf/all/arp_ignore"
host h50 192.0.2.50 00:00:5e:00:53:32 "
        ip link add link h50 name h50.10 type vlan id 10
        ip addr add 198.51.100.10/24 dev h50.10
        ip link set h50.10 up"

if [ -n "${TMPDIR:-}" ] && [ -d "$TMPDIR" ]; then hosts_dir=$TMPDIR; else hosts_dir=/tmp; fi
hosts=$(mktemp "$hosts_dir/fakelan-hosts.XXXXXX")
printf '127.0.0.1\tlocalhost\n192.0.2.10\thost10.test\n' > "$hosts"
mount --bind "$hosts" /etc/hosts 2>/dev/null || true
rm -f "$hosts"

# Wait until scan0 can send.
i=0
while ! ip link show scan0 | grep -q 'state UP' && [ $i -lt 100 ]; do sleep 0.01; i=$((i + 1)); done

rc=0
"$@" || rc=$?
exit $rc
