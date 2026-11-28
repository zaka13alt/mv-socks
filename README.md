# mv-socks

A SOCKS5 proxy whose traffic egresses through a **Mullvad WireGuard tunnel isolated
in a Linux network namespace**, with **per-connection exit-IP rotation** across
Mullvad relays. The host's own routing is left completely untouched — only traffic
that is explicitly sent to the in-namespace SOCKS server goes out over Mullvad.

No credentials ship in this repo. You bring your own Mullvad WireGuard config.

## Why

If every outbound request leaves from a single exit IP, services that
rate-limit or fingerprint per-IP (CAPTCHAs, anti-abuse, game backends) will flag
that one IP under load. mv-socks spreads egress across many Mullvad relays so no
single exit IP gets burned, while keeping the tunnel off the host's default route
(so SSH, the web server, etc. are unaffected).

## How it works

```
         host netns                     │   "mv" netns (isolated)
                                         │
 app ──SOCKS5──> veth-h 10.200.0.1  <────┼────>  veth-m 10.200.0.2 ──> mv-proxy.js (SOCKS5 :1080)
                                         │                                   │
                                         │                          wgm (kernel WireGuard)
                                         │                                   │
                                         │                         Mullvad relay  ──> internet
```

1. **mv-tunnel** (`mv-up.sh`) creates the `mv` netns, builds a kernel-WireGuard
   interface (`wgm`) in the host ns so its outer UDP socket uses the host's
   network, then moves the plaintext side into the namespace. The default route
   *inside the ns* points at the tunnel; the host's routing never changes. A
   `veth` pair (`10.200.0.1` host ⇄ `10.200.0.2` ns) lets the host reach the
   in-ns SOCKS. MSS is clamped for the 1280-MTU tunnel; Mullvad's resolver
   (`10.64.0.1`) is set for in-ns DNS.
2. **mv-socks** (`mv-proxy.js socks 10.200.0.2 1080`) runs a dependency-free
   SOCKS5 server **inside** the ns. In SOCKS mode it chains *every* connection
   through a random Mullvad **per-relay SOCKS5** proxy (reached over the base
   tunnel), giving per-connection exit rotation **without** touching the base
   tunnel — so an in-flight connection's exit never changes mid-handshake. A
   dead/overloaded relay is retried with another.
3. **mv-rotate** (`mv-rotate.sh`, on `mv-rotate.timer`) additionally rotates the
   **base** WireGuard peer periodically. A candidate relay is probed over a `/32`
   route first and only promoted to the default route after it handshakes and
   passes live traffic, so a dead candidate never black-holes active connections.
4. **mv-relay / mv-socat** (optional, pick one) bridge `127.0.0.1:35344` on the
   host to the in-ns SOCKS, so host apps can point at a localhost address instead
   of the veth IP. `mv-relay` uses `mv-proxy.js relay` (no extra deps); `mv-socat`
   uses `socat`.

## Components

| file | role |
|------|------|
| `mv-proxy.js` | SOCKS5 server (`socks` mode) + plain TCP relay (`relay` mode), zero deps |
| `mv-up.sh` | create the `mv` netns + kernel-WG tunnel + veth bridge |
| `mv-down.sh` | tear the netns down (host untouched) |
| `mv-rotate.sh` | rotate the base WG exit relay safely (probe-then-promote) |
| `systemd/*.service`, `*.timer` | run/order the above |
| `mv-relays.example.txt` | format + generator for the rotation pool |

## Setup

Requires: Linux with `wireguard` (kernel module), `iproute2`, `iptables`,
`node` (any recent version — `mv-proxy.js` has no npm dependencies), and
`socat` only if you use `mv-socat`.

```sh
# 1. install scripts
sudo install -m0755 mv-proxy.js mv-up.sh mv-down.sh mv-rotate.sh /usr/local/sbin/

# 2. install units
sudo cp systemd/*.service systemd/*.timer /etc/systemd/system/
sudo cp -r systemd/mv-socks.service.d /etc/systemd/system/
sudo systemctl daemon-reload

# 3. bring your own Mullvad WireGuard config (standard wg-quick format:
#    PrivateKey / PublicKey / Endpoint / Address). NOT in this repo.
sudo install -m0600 /path/to/your-mullvad.conf /etc/wireguard/mv.conf
#    (or point mv-up.sh at it with: Environment=MV_WG_CONF=/path in a drop-in)

# 4. generate the rotation pool (see mv-relays.example.txt for the one-liner)
sudo sh -c 'curl ... > /etc/wireguard/mv-relays.txt'   # path = POOL in mv-rotate.sh

# 5. start it
sudo systemctl enable --now mv-tunnel mv-socks
sudo systemctl enable --now mv-rotate.timer   # optional base-tunnel rotation
sudo systemctl enable --now mv-relay           # optional localhost bridge

# 6. use it
curl --socks5-hostname 10.200.0.2:1080 https://am.i.mullvad.net/ip
#    or, with mv-relay/mv-socat: --socks5-hostname 127.0.0.1:35344
```

## Security notes

- **No secrets in this repo.** Your Mullvad PrivateKey stays in your own
  `/etc/wireguard/mv.conf` (gitignored pattern). `mv-up.sh` reads it at runtime.
- The in-ns SOCKS listens on `10.200.0.2` (internal veth) — **do not bind or
  expose it on a public interface.** Reach it from the host over the veth, or via
  the `mv-relay`/`mv-socat` bridge on `127.0.0.1`. An open, unauthenticated SOCKS
  on a public IP is an open relay and will be abused.
- The SOCKS relay hostnames in `mv-proxy.js` and the pool in `mv-relays.txt` are
  **public** Mullvad relay data — edit them to pick regions/providers.
