// Dual-mode async TCP helper for the Mullvad kernel-WG netns path.
//   node mv-proxy.js socks  <listenIP> <port>              -> SOCKS5 server (runs inside the netns)
//   node mv-proxy.js relay  <listenIP> <port> <dstIP> <dstPort>  -> plain TCP relay (runs on the host)
//
// SOCKS mode chains EVERY connection through a random Ashburn (qas) Mullvad
// per-relay SOCKS5 proxy, reached through the base WG tunnel. That gives
// per-connection exit-IP rotation across all Ashburn relays WITHOUT touching the
// base tunnel -- so an in-flight connection's exit never changes mid-handshake
// (which is what caused the intermittent libcurl error 35 with peer swapping).
// A dead/overloaded relay is retried with another, so one bad relay can't fail
// the request.
"use strict";
const net = require("net");
const dns = require("dns");

const mode = process.argv[2];

function pipe(a, b) {
  a.pipe(b);
  b.pipe(a);
  const kill = () => { a.destroy(); b.destroy(); };
  a.on("error", kill); b.on("error", kill);
  a.on("close", () => b.destroy()); b.on("close", () => a.destroy());
}

// Tzulo + Zenlayer(Washington DC) Mullvad per-relay SOCKS5 proxies -- the
// providers Roblox tolerates. Resolved to internal 10.124.x addresses through
// the tunnel at startup, refreshed periodically.
const RELAYS = ["us-nyc-wg-socks5-801.relays.mullvad.net","us-nyc-wg-socks5-802.relays.mullvad.net","us-nyc-wg-socks5-803.relays.mullvad.net","us-nyc-wg-socks5-804.relays.mullvad.net","us-nyc-wg-socks5-805.relays.mullvad.net","us-nyc-wg-socks5-806.relays.mullvad.net","us-nyc-wg-socks5-807.relays.mullvad.net","us-nyc-wg-socks5-808.relays.mullvad.net","us-qas-wg-socks5-301.relays.mullvad.net","us-qas-wg-socks5-302.relays.mullvad.net","us-qas-wg-socks5-303.relays.mullvad.net","us-qas-wg-socks5-304.relays.mullvad.net","us-qas-wg-socks5-305.relays.mullvad.net","us-qas-wg-socks5-306.relays.mullvad.net","us-qas-wg-socks5-307.relays.mullvad.net","us-qas-wg-socks5-308.relays.mullvad.net","us-was-wg-socks5-001.relays.mullvad.net","us-was-wg-socks5-002.relays.mullvad.net","us-atl-wg-socks5-401.relays.mullvad.net","us-atl-wg-socks5-402.relays.mullvad.net","us-atl-wg-socks5-403.relays.mullvad.net","us-atl-wg-socks5-404.relays.mullvad.net","us-atl-wg-socks5-405.relays.mullvad.net","us-atl-wg-socks5-406.relays.mullvad.net","us-atl-wg-socks5-407.relays.mullvad.net","us-atl-wg-socks5-408.relays.mullvad.net","us-rag-wg-socks5-201.relays.mullvad.net","us-rag-wg-socks5-202.relays.mullvad.net","us-rag-wg-socks5-203.relays.mullvad.net","us-rag-wg-socks5-204.relays.mullvad.net","us-rag-wg-socks5-205.relays.mullvad.net","us-rag-wg-socks5-206.relays.mullvad.net","us-rag-wg-socks5-207.relays.mullvad.net"];
const RELAY_PORT = 1080;
let RELAY_IPS = RELAYS.slice(); // hostnames until first resolve replaces them

function refreshRelays() {
  let pending = RELAYS.length;
  const out = [];
  for (const h of RELAYS) {
    dns.lookup(h, { family: 4 }, (err, addr) => {
      if (!err && addr) out.push(addr);
      if (--pending === 0 && out.length) RELAY_IPS = out;
    });
  }
}
function pickRelay() { return RELAY_IPS[(Math.random() * RELAY_IPS.length) | 0]; }

// Open a SOCKS5 tunnel to host:dport through a random Ashburn relay. Calls
// onReady(upstreamSocket, leftoverBuffer) on success, onFail() after exhausting
// retries. Never changes an already-established connection.
function dialVia(host, dport, triesLeft, onReady, onFail) {
  const up = net.connect(RELAY_PORT, pickRelay());
  up.setNoDelay(true);
  let phase = 0, hs = Buffer.alloc(0), settled = false;
  const fail = () => {
    if (settled) return; settled = true; up.destroy();
    if (triesLeft > 0) dialVia(host, dport, triesLeft - 1, onReady, onFail); else onFail();
  };
  up.on("error", fail);
  up.on("close", () => { if (!settled) fail(); });
  up.on("connect", () => up.write(Buffer.from([0x05, 0x01, 0x00]))); // greeting, no-auth
  up.on("data", (d) => {
    hs = Buffer.concat([hs, d]);
    if (phase === 0) {
      if (hs.length < 2) return;
      if (hs[0] !== 0x05 || hs[1] !== 0x00) return fail();
      hs = hs.subarray(2);
      const hb = Buffer.from(host);
      const req = Buffer.alloc(5 + hb.length + 2);
      req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03; req[4] = hb.length;
      hb.copy(req, 5); req.writeUInt16BE(dport, 5 + hb.length);
      up.write(req); phase = 1;
    }
    if (phase === 1) {
      if (hs.length < 4) return;
      if (hs[0] !== 0x05 || hs[1] !== 0x00) return fail(); // CONNECT refused -> try another relay
      const atyp = hs[3];
      let rlen;
      if (atyp === 0x01) rlen = 10;
      else if (atyp === 0x04) rlen = 22;
      else if (atyp === 0x03) { if (hs.length < 5) return; rlen = 7 + hs[4]; }
      else return fail();
      if (hs.length < rlen) return;
      const leftover = hs.subarray(rlen);
      settled = true; phase = 2;
      up.removeAllListeners("data"); up.removeAllListeners("close"); up.removeAllListeners("error");
      onReady(up, leftover);
    }
  });
}

if (mode === "relay") {
  const [, , , listenIP, port, dstIP, dstPort] = process.argv;
  net.createServer((client) => {
    client.on("error", () => client.destroy());
    const up = net.connect(Number(dstPort), dstIP);
    up.on("error", () => { client.destroy(); up.destroy(); });
    up.on("connect", () => pipe(client, up));
  }).on("error", (e) => { console.error("relay listen error", e.message); process.exit(1); })
    .listen(Number(port), listenIP, () => console.error(`relay ${listenIP}:${port} -> ${dstIP}:${dstPort}`));

} else if (mode === "socks") {
  const [, , , listenIP, port] = process.argv;
  refreshRelays();
  setInterval(refreshRelays, 10 * 60 * 1000).unref();
  net.createServer((c) => {
    c.on("error", () => c.destroy());
    let stage = 0; // 0=greeting 1=request 2=streaming
    let buf = Buffer.alloc(0);
    c.on("data", (d) => {
      if (stage === 2) return;
      buf = Buffer.concat([buf, d]);
      if (stage === 0) {
        if (buf.length < 2) return;
        const n = buf[1];
        if (buf.length < 2 + n) return;
        buf = buf.subarray(2 + n);
        c.write(Buffer.from([0x05, 0x00])); // no auth
        stage = 1;
      }
      if (stage === 1) {
        if (buf.length < 4) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x01) { c.end(Buffer.from([0x05, 0x07, 0, 1, 0,0,0,0, 0,0])); return; }
        const atyp = buf[3];
        let host, offset;
        if (atyp === 0x01) { if (buf.length < 10) return; host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`; offset = 8; }
        else if (atyp === 0x03) { const l = buf[4]; if (buf.length < 5 + l + 2) return; host = buf.subarray(5, 5 + l).toString(); offset = 5 + l; }
        else if (atyp === 0x04) { if (buf.length < 22) return; const p = []; for (let i = 0; i < 16; i += 2) p.push(buf.readUInt16BE(4 + i).toString(16)); host = p.join(":"); offset = 20; }
        else { c.end(Buffer.from([0x05, 0x08, 0, 1, 0,0,0,0, 0,0])); return; }
        const dport = buf.readUInt16BE(offset);
        const rest = buf.subarray(offset + 2);
        stage = 2;
        c.pause();
        dialVia(host, dport, 3, (up, leftover) => {
          c.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0,0,0,0, 0,0]));
          if (rest.length) up.write(rest);
          if (leftover && leftover.length) c.write(leftover);
          pipe(c, up);
          c.resume();
        }, () => { try { c.end(Buffer.from([0x05, 0x05, 0, 1, 0,0,0,0, 0,0])); } catch {} });
      }
    });
  }).on("error", (e) => { console.error("socks listen error", e.message); process.exit(1); })
    .listen(Number(port), listenIP, () => console.error(`socks5 ${listenIP}:${port} (per-conn Ashburn rotation)`));

} else {
  console.error("usage: mv-proxy.js socks <ip> <port> | relay <ip> <port> <dstIP> <dstPort>");
  process.exit(2);
}
