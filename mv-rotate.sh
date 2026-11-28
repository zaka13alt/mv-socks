#!/usr/bin/env bash
# Rotate the Mullvad exit relay for the 'mv' netns (kernel-WG iface 'wgm') to a
# fresh random US relay from the pool, in place (same key + Mullvad Address).
#
# Why: all proxy traffic egresses one exit IP. At scale (~200 users) Roblox/Arkose
# flags that single IP and loops everyone on "press & hold". Rotating the exit IP
# keeps any one IP from being burned (the 403 / permanent-flag problem).
#
# Safety: a candidate relay is probed over a /32 route FIRST (the live default
# route stays on the current peer). Only after it handshakes AND passes real
# traffic is it promoted to 0.0.0.0/0 and the old peer removed. A dead candidate
# therefore never black-holes the 200 users on the tunnel.
set -uo pipefail

NETNS=mv
IFACE=wgm
POOL=/etc/wireguard/mv-relays.txt
LOG=/var/log/mv-rotate.log
PROBE=1.1.1.1          # probed over a /32 so it routes via the candidate only
TRIES=6               # try up to N random relays until one is healthy

nsx(){ ip netns exec "$NETNS" "$@"; }
log(){ echo "$(date -u +%FT%TZ) $*" >>"$LOG" 2>/dev/null; }

[ -r "$POOL" ] || { log "pool $POOL missing"; exit 1; }
nsx wg show "$IFACE" >/dev/null 2>&1 || { log "iface $IFACE not up in netns $NETNS"; exit 1; }

peers(){ nsx wg show "$IFACE" peers 2>/dev/null; }

promote(){ # $1=pub $2=ep $3=host ; returns 0 if healthy+promoted
  local pub=$1 ep=$2 host=$3 hs ok=0 i
  # already the active peer? nothing to do
  if [ "$(peers | tr '\n' ' ')" = "$pub " ]; then log "already on $host; skip"; return 0; fi
  # add candidate with a probe-only route (current default route untouched)
  nsx wg set "$IFACE" peer "$pub" endpoint "$ep" allowed-ips "$PROBE/32" persistent-keepalive 25 2>/dev/null || return 1
  for i in $(seq 1 8); do
    sleep 1
    hs=$(nsx wg show "$IFACE" latest-handshakes | awk -v p="$pub" '$1==p{print $2}')
    [ -n "${hs:-}" ] && [ "$hs" -gt 0 ] || continue
    if nsx curl -s --max-time 3 -o /dev/null "https://$PROBE" 2>/dev/null; then ok=1; break; fi
    nsx ping -c1 -W2 "$PROBE" >/dev/null 2>&1 && { ok=1; break; }
  done
  if [ "$ok" = 1 ]; then
    nsx wg set "$IFACE" peer "$pub" allowed-ips 0.0.0.0/0,::/0   # promote to default route
    local p; for p in $(peers); do [ "$p" = "$pub" ] || nsx wg set "$IFACE" peer "$p" remove; done
    log "rotated -> $host ($ep)"
    return 0
  fi
  nsx wg set "$IFACE" peer "$pub" remove 2>/dev/null   # drop dead candidate; old peer still default
  log "candidate $host ($ep) unhealthy; kept current exit"
  return 1
}

n=0
while IFS=$'\t' read -r pub ep host; do
  [ -n "${pub:-}" ] || continue
  promote "$pub" "$ep" "$host" && exit 0
  n=$((n+1)); [ "$n" -ge "$TRIES" ] && break
done < <(shuf "$POOL")

log "rotation failed after $n tries; left tunnel as-is"
exit 1
