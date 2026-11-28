#!/usr/bin/env bash
# Bring up a kernel-WireGuard Mullvad tunnel in an isolated netns "mv", plus a
# veth bridge to the host. The encrypted UDP egresses the host net (the iface is
# created in the host ns, then moved), so the host's own routing is untouched.
#
# Bring your own Mullvad WireGuard config at $SRC (standard wg-quick format with
# PrivateKey / PublicKey / Endpoint / Address). Nothing secret ships in this repo.
set -euo pipefail
NS=mv
IF=wgm
SRC=${MV_WG_CONF:-/etc/wireguard/mv.conf}   # your Mullvad WG config (NOT in repo)

[ -r "$SRC" ] || { echo "mv-up: WG config $SRC not found (set MV_WG_CONF)"; exit 1; }

# idempotent teardown of any previous run
ip netns del "$NS" 2>/dev/null || true
ip link del veth-h 2>/dev/null || true

ip netns add "$NS"
ip netns exec "$NS" ip link set lo up

# kernel WG interface: create in host ns so its outer UDP socket uses host net,
# then move the plaintext side into the namespace
ip link add "$IF" type wireguard
ip link set "$IF" netns "$NS"

pk=$(grep -i '^PrivateKey' "$SRC"  | head -1 | cut -d= -f2- | tr -d ' ')
peer=$(grep -i '^PublicKey' "$SRC" | head -1 | cut -d= -f2- | tr -d ' ')
ep=$(grep -i '^Endpoint' "$SRC"    | head -1 | cut -d= -f2- | tr -d ' ')
tmp=$(mktemp); chmod 600 "$tmp"
printf '[Interface]\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s\nPersistentKeepalive = 25\n' \
  "$pk" "$peer" "$ep" > "$tmp"
ip netns exec "$NS" wg setconf "$IF" "$tmp"
rm -f "$tmp"

# Mullvad-assigned interface address(es), read from your config's Address line
addr4=$(grep -i '^Address' "$SRC" | head -1 | cut -d= -f2- | tr ',' '\n' | grep -v ':' | tr -d ' ' | head -1)
addr6=$(grep -i '^Address' "$SRC" | head -1 | cut -d= -f2- | tr ',' '\n' | grep ':'  | tr -d ' ' | head -1)
[ -n "$addr4" ] && ip -n "$NS" addr add "$addr4" dev "$IF"
[ -n "$addr6" ] && { ip -n "$NS" addr add "$addr6" dev "$IF" 2>/dev/null || true; }
ip -n "$NS" link set "$IF" mtu 1280 up
ip -n "$NS" route add default dev "$IF"
ip -n "$NS" -6 route add default dev "$IF" 2>/dev/null || true

# veth bridge host <-> netns so the host can reach the in-ns SOCKS
ip link add veth-h type veth peer name veth-m
ip link set veth-m netns "$NS"
ip addr add 10.200.0.1/30 dev veth-h
ip link set veth-h up
ip -n "$NS" addr add 10.200.0.2/30 dev veth-m
ip -n "$NS" link set veth-m up

# MSS clamp: the 1280 tunnel blackholes full-size TCP otherwise
ip netns exec "$NS" iptables -t mangle -A POSTROUTING -o "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
ip netns exec "$NS" iptables -t mangle -A OUTPUT      -o "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240

# DNS for anything resolving inside the ns (Mullvad resolver, via the tunnel)
mkdir -p /etc/netns/"$NS"
echo "nameserver 10.64.0.1" > /etc/netns/"$NS"/resolv.conf

# high-connection TCP tuning inside the ns
ip netns exec "$NS" sysctl -w net.ipv4.tcp_tw_reuse=1 net.ipv4.tcp_fin_timeout=15 net.core.somaxconn=4096 "net.ipv4.ip_local_port_range=10240 65535" >/dev/null 2>&1 || true

echo "mv-up: netns $NS ready (kernel WG $IF, socks target 10.200.0.2)"
