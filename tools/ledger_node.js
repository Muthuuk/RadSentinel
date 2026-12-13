#!/usr/bin/env node
/* ledger_node.js - one RadSentinel ledger node as its own operating-system process, talking to the others over HTTP.
 *
 *   node tools/ledger_node.js --dir data/ledger/_runs/net1/nA --port 7101
 *
 * <dir>/config.json holds this node's id, its peers' URLs and the path of the shared genesis block; <dir>/key.json holds
 * this node's private endorsement key and is read by this process only. The three processes therefore have separate
 * memory, separate keys and separate failure (one can be stopped while the others run). They still run on one machine
 * under one administrator, so this is a multi-process test network, not separate hospitals.
 *
 * Protocol (same rules as js/ledger.js): records arrive at any node and are passed on to the others (gossip). The leader
 * for (next height, round) builds a block from waiting records, asks the peers to endorse it, and when it has 2 of 3
 * endorsements sends the final block to everyone. If no block arrives for TIMEOUT_MS while records are waiting, each node
 * moves to the next round, so a silent leader is replaced. Nodes that fall behind fetch missing blocks from a peer.
 *
 * Endpoints: POST /submit {records}, POST /gossip {records}, POST /endorse {block}, POST /final {block},
 *            GET /status, GET /blocks?from=h, POST /fault {offline, equivocate, endorseAnything, isolate:[ids], skewMs}
 */
"use strict";
const http = require("http"), fs = require("fs"), path = require("path");
const PV = require("../js/provenance.js"), LG = require("../js/ledger.js");
const arg = (k, d) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : d; };
const DIR = arg("dir"), PORT = Number(arg("port")), BATCH_MS = Number(arg("batch-ms", 15)), MAX_BATCH = Number(arg("max-batch", 200)), TIMEOUT_MS = Number(arg("timeout-ms", 600));
const cfg = JSON.parse(fs.readFileSync(path.join(DIR, "config.json"), "utf8"));
const keyJwk = JSON.parse(fs.readFileSync(path.join(DIR, "key.json"), "utf8"));
const genesis = JSON.parse(fs.readFileSync(cfg.genesis, "utf8"));
const fault = { offline: false, isolate: [], skewMs: 0 };
let node, mempool = new Map(), round = 0, lastProgress = Date.now(), busy = false;
const stats = { proposed: 0, finalised: 0, endorseRefused: 0, finalRefused: 0 };

function post(url, obj, timeout) {
  return new Promise((resolve) => {
    const data = Buffer.from(JSON.stringify(obj)), u = new URL(url);
    const req = http.request({ hostname: u.hostname, port: u.port, path: u.pathname, method: "POST", headers: { "content-type": "application/json", "content-length": data.length, "x-from": cfg.id }, timeout: timeout || 3000 }, (res) => {
      const ch = []; res.on("data", (c) => ch.push(c)); res.on("end", () => { try { resolve(JSON.parse(Buffer.concat(ch).toString() || "{}")); } catch (e) { resolve({ ok: false, reason: "bad reply" }); } });
    });
    req.on("error", () => resolve({ ok: false, reason: "unreachable" })); req.on("timeout", () => { req.destroy(); resolve({ ok: false, reason: "timeout" }); });
    req.end(data);
  });
}
function get(url) { return new Promise((resolve) => { http.get(url, { headers: { "x-from": cfg.id }, timeout: 3000 }, (res) => { const ch = []; res.on("data", (c) => ch.push(c)); res.on("end", () => { try { resolve(JSON.parse(Buffer.concat(ch).toString())); } catch (e) { resolve(null); } }); }).on("error", () => resolve(null)); }); }
const peers = () => Object.entries(cfg.peers).filter(([id]) => !fault.isolate.includes(id));

async function catchUp(fromUrl) {
  const blocks = await get(fromUrl + "/blocks?from=" + (node.tip().height + 1));
  if (!Array.isArray(blocks)) return;
  for (const b of blocks) { const r = await node.accept(b); if (!r.ok) break; onFinal(b); }
}
function onFinal(b) { b.records.forEach((r) => mempool.delete(r.id)); round = 0; lastProgress = Date.now(); stats.finalised++; }

async function tick() {
  if (busy || fault.offline) return;
  if (mempool.size && Date.now() - lastProgress > TIMEOUT_MS * (round + 1)) { round = Math.min(round + 1, 10); }
  if (!mempool.size || node.leader(round) !== cfg.id) return;
  busy = true;
  try {
    const recs = [...mempool.values()].slice(0, MAX_BATCH).map((r) => JSON.parse(JSON.stringify(r)));
    const { block, rejected } = await node.propose(recs, round);
    rejected.forEach((x) => mempool.delete(x.record.id));
    if (!block.records.length) return;
    const own = await node.endorse(block); if (!own.ok) { round = Math.min(round + 1, 10); return; }
    block.endorsements.push(own.e); stats.proposed++;
    const replies = await Promise.all(peers().map(([, url]) => post(url + "/endorse", { block }, 2000)));
    replies.forEach((r) => { if (r.ok && r.e) block.endorsements.push(r.e); });
    if (block.endorsements.length < node.quorum()) return;
    const acc = await node.accept(block);
    if (acc.ok) { onFinal(block); await Promise.all(peers().map(([, url]) => post(url + "/final", { block }, 3000))); }
  } finally { busy = false; }
}

async function handle(req, body) {
  const from = req.headers["x-from"];
  if (fault.offline || (from && fault.isolate.includes(from))) return [503, { ok: false, reason: "offline" }];
  const u = new URL(req.url, "http://x");
  if (req.method === "GET" && u.pathname === "/status") return [200, { id: cfg.id, height: node.tip().height, head: node.tip().hash, mempool: mempool.size, alarms: node.alarms.map((a) => ({ type: a.type, height: a.height, equivocators: a.equivocators })), stats, round }];
  if (req.method === "GET" && u.pathname === "/blocks") return [200, node.blocks.slice(Number(u.searchParams.get("from") || 1))];
  if (req.method === "GET" && u.pathname === "/outcome") return [200, { outcome: node.outcomes.get(u.searchParams.get("id")) || null, included: node.state.has("ids", u.searchParams.get("id")) }];
  if (req.method !== "POST") return [404, {}];
  const msg = body ? JSON.parse(body) : {};
  if (u.pathname === "/fault") { Object.assign(fault, msg); Object.assign(node.behaviour, { equivocate: !!msg.equivocate, endorseAnything: !!msg.endorseAnything }); if (msg.skewMs !== undefined) node.clock = () => Date.now() + Number(msg.skewMs); return [200, { ok: true, fault }]; }
  if (u.pathname === "/submit" || u.pathname === "/gossip") {
    const fresh = (msg.records || []).filter((r) => r.id && !mempool.has(r.id) && !node.state.has("ids", r.id));
    fresh.forEach((r) => mempool.set(r.id, r));
    if (u.pathname === "/submit" && fresh.length) peers().forEach(([, url]) => post(url + "/gossip", { records: fresh }));
    return [200, { ok: true, queued: fresh.length }];
  }
  if (u.pathname === "/endorse") {
    const b = msg.block;
    if (b.height > node.tip().height + 1 && from && cfg.peers[from]) await catchUp(cfg.peers[from]);
    const r = await node.endorse(b); if (!r.ok) stats.endorseRefused++;
    return [200, r];
  }
  if (u.pathname === "/final") {
    const b = msg.block;
    if (b.height > node.tip().height + 1 && from && cfg.peers[from]) await catchUp(cfg.peers[from]);
    const r = await node.accept(b);
    if (r.ok && !r.duplicate) onFinal(b); else if (!r.ok) stats.finalRefused++;
    return [200, r];
  }
  return [404, {}];
}

(async () => {
  node = new LG.LedgerNode({ id: cfg.id, org: cfg.org, endorsePriv: await PV.importPriv(keyJwk), genesis });
  http.createServer((req, res) => {
    const ch = []; req.on("data", (c) => ch.push(c));
    req.on("end", async () => {
      let code = 500, out = { ok: false };
      try { [code, out] = await handle(req, Buffer.concat(ch).toString()); } catch (e) { out = { ok: false, reason: e.message }; }
      const d = Buffer.from(JSON.stringify(out)); res.writeHead(code, { "content-type": "application/json", "content-length": d.length }); res.end(d);
    });
  }).listen(PORT, "127.0.0.1", () => { process.stdout.write(`ready ${cfg.id} ${PORT}\n`); });
  setInterval(() => { tick().catch((e) => process.stderr.write("tick: " + e.message + "\n")); }, BATCH_MS);
  // a node that missed blocks (for example after a network split) asks its peers every second
  setInterval(async () => { if (fault.offline) return; for (const [, url] of peers()) { const s = await get(url + "/status"); if (s && s.height > node.tip().height) { await catchUp(url); break; } } }, 1000);
})();
