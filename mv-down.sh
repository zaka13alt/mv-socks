#!/usr/bin/env bash
# Tear down the kernel-WG Mullvad netns. Host routing/wireproxy untouched.
NS=mv
ip netns del "$NS" 2>/dev/null || true   # also removes wgm, veth-m, in-ns iptables
ip link del veth-h 2>/dev/null || true
echo "mv-down: netns $NS removed"
