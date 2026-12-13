/* ledger.js - RadSentinel v3.0: a small permissioned ledger (blocks, Merkle proofs, endorsement by 2 of 3 nodes).
 *
 * What it is: a ledger kept by a fixed, known set of organisations (here two hospitals and an auditor). Each block
 * lists records; a block is final only when a majority of the active nodes (2 of 3) have signed ("endorsed") it.
 * Every node checks every record against the rules in contracts.js before endorsing. Each block names the block before
 * it, so changing anything already recorded breaks the chain and the endorsements.
 *
 * Protocol, stated exactly (section 5 of the v1.1 design):
 *   chain id       fixed in the genesis block; every signature and record id includes it (no replay across chains)
 *   height         block number; a node only endorses height = its tip + 1 and prevHash = its tip's hash
 *   leader         the node allowed to propose at (height, round) is active nodes sorted by id, index (height+round) mod n;
 *                  round goes up when a leader is silent (rounds 0..MAX_ROUND)
 *   time           the proposer's clock, "locally asserted"; endorsers refuse it if it is more than 60 s from their own
 *                  clock or earlier than the previous block. It is not a trusted timestamp.
 *   finality       a block is final with endorsements from a majority of active nodes (2 of 3); nodes only append final
 *                  blocks
 *   equivocation   an honest node never endorses two different blocks at the same height and round; a final block that conflicts
 *                  with one a node already holds raises a "fork" alarm with both sets of endorsements as evidence
 *   replay         record ids (which include a random nonce and the chain id) are never accepted twice
 *   keys           node keys change only through ROTATE_KEY records signed by two organisations; after rotation the
 *                  old key's endorsements are refused
 * Threat assumptions: with 3 nodes and a threshold of 2, the ledger keeps working with one node down (crash fault), and
 * one node that endorses two conflicting blocks is detected (with proof) but not prevented. Two colluding nodes can
 * finalise blocks the third rejects; the third node and anyone holding an earlier receipt detect it. This is not a
 * Byzantine-fault-tolerant protocol, which would need at least 4 nodes.
 */
(function (global) {
  "use strict";
  const PV = global.RadProvenance || require("./provenance.js");
  const CT = global.RadContracts || require("./contracts.js");
  const ZERO = "0".repeat(64), MAX_ROUND = 10, SKEW_MS = 60000;

  /* ---------- Merkle tree over record ids (domain-separated; an odd node is carried up unchanged) ---------- */
  const leafH = (id) => PV.sha256Hex("rs-leaf-1:" + id), nodeH = (l, r) => PV.sha256Hex("rs-node-1:" + l + r);
  async function merkleLevels(ids) {
    if (!ids.length) return [[await PV.sha256Hex("rs-empty-1")]];
    const levels = [await Promise.all(ids.map(leafH))];
    while (levels[levels.length - 1].length > 1) {
      const cur = levels[levels.length - 1], nxt = [];
      for (let i = 0; i < cur.length; i += 2) nxt.push(i + 1 < cur.length ? await nodeH(cur[i], cur[i + 1]) : cur[i]);
      levels.push(nxt);
    }
    return levels;
  }
  async function merkleRoot(ids) { const L = await merkleLevels(ids); return L[L.length - 1][0]; }
  /** Proof that ids[index] is in the tree: the sibling hashes from the leaf to the root. */
  async function merkleProof(ids, index) {
    const L = await merkleLevels(ids), path = [];
    let i = index;
    for (let lv = 0; lv < L.length - 1; lv++) {
      const cur = L[lv], sib = i % 2 ? i - 1 : i + 1;
      if (sib < cur.length) path.push({ side: i % 2 ? "L" : "R", h: cur[sib] });
      i = Math.floor(i / 2);
    }
    return path;
  }
  async function verifyProof(id, path, root) {
    let h = await leafH(id);
    for (const p of path) h = p.side === "L" ? await nodeH(p.h, h) : await nodeH(h, p.h);
    return h === root;
  }

  /* ---------- blocks ---------- */
  const headerOf = (b) => ({ chainId: b.chainId, height: b.height, prevHash: b.prevHash, proposer: b.proposer, round: b.round, time: b.time, merkleRoot: b.merkleRoot, n: b.records.length });
  const blockHash = (b) => PV.sha256Hex(PV.canon(headerOf(b)));
  const endorsePart = (chainId, height, hash) => ({ chainId, purpose: "rs-endorse-1", height, hash });

  /** Builds the genesis block. orgs: {HA:{name,pub}}, nodes: {nA:{org,endorsePub}}, artefacts: [{kind,version,hash}]. */
  async function makeGenesis(chainId, orgs, nodes, artefacts, time) {
    const rec = { type: "GENESIS", body: { orgs, nodes, artefacts: artefacts || [] } };
    rec.id = await PV.sha256Hex(PV.canon({ chainId, genesis: rec.body }));
    const b = { chainId, height: 0, prevHash: ZERO, proposer: "genesis", round: 0, time: time || new Date().toISOString(), records: [rec] };
    b.merkleRoot = await merkleRoot([rec.id]); b.hash = await blockHash(b); b.endorsements = [];
    return b;
  }
  function stateFromGenesis(g) {
    const st = new CT.State(), b = g.records[0].body;
    Object.entries(b.orgs).forEach(([k, o]) => st.set("orgs", k, { pub: o.pub, name: o.name || k, active: true }));
    Object.entries(b.nodes).forEach(([k, n]) => st.set("nodes", k, { org: n.org, endorsePub: n.endorsePub, active: true }));
    (b.artefacts || []).forEach((a) => st.set("artefacts", a.hash, { kind: a.kind, version: a.version, status: "approved" }));
    st.set("ids", g.records[0].id, { height: 0, type: "GENESIS" });
    return st;
  }
  const activeNodes = (st) => [...st.all("nodes").entries()].filter(([, n]) => n.active).map(([k]) => k).sort();
  const quorum = (st) => Math.floor(activeNodes(st).length / 2) + 1;
  const leaderFor = (st, height, round) => { const a = activeNodes(st); return a[(height + round) % a.length]; };

  /** Checks a block's endorsements against the node keys in force before the block. Returns the set of valid signers. */
  async function validEndorsers(st, b) {
    const ok = new Set();
    for (const e of b.endorsements || []) {
      const n = st.get("nodes", e.node);
      if (!n || !n.active || ok.has(e.node)) continue;
      if (await PV.verify(n.endorsePub, endorsePart(b.chainId, b.height, b.hash), e.sig)) ok.add(e.node);
    }
    return ok;
  }
  /** Checks a block's structure and applies its records on a child state. Returns { ok, reason, child, results }. */
  async function checkBlock(st, tip, b, opts) {
    opts = opts || {};
    if (b.chainId !== tip.chainId) return { ok: false, reason: "wrong chain id" };
    if (b.height !== tip.height + 1) return { ok: false, reason: `wrong height ${b.height} (expected ${tip.height + 1})` };
    if (b.prevHash !== tip.hash) return { ok: false, reason: "does not follow the current last block" };
    if (!Number.isInteger(b.round) || b.round < 0 || b.round > MAX_ROUND) return { ok: false, reason: "bad round" };
    if (b.proposer !== leaderFor(st, b.height, b.round)) return { ok: false, reason: `${b.proposer} is not the leader for this height and round` };
    if (!(b.time >= tip.time)) return { ok: false, reason: "time goes backwards" };
    if (opts.clock && Math.abs(Date.parse(b.time) - opts.clock()) > SKEW_MS) return { ok: false, reason: "block time is more than 60 s from this node's clock" };
    if (await blockHash(b) !== b.hash) return { ok: false, reason: "block hash does not match its header" };
    const ids = b.records.map((r) => r.id);
    if (new Set(ids).size !== ids.length) return { ok: false, reason: "duplicate record in block" };
    if (await merkleRoot(ids) !== b.merkleRoot) return { ok: false, reason: "Merkle root does not match the records" };
    const child = st.fork(), results = [];
    for (const r of b.records) {
      const res = await CT.apply(child, r, { chainId: b.chainId, height: b.height, blockTime: b.time });
      results.push(res);
      if (!res.ok) return { ok: false, reason: `record ${String(r.id).slice(0, 10)}... rejected: ${res.reason}` };
    }
    return { ok: true, child, results };
  }

  /* ---------- a node ---------- */
  class LedgerNode {
    /** opts: { id, org, endorsePriv (CryptoKey), genesis, clock, behaviour } */
    constructor(opts) {
      this.id = opts.id; this.org = opts.org; this.key = opts.endorsePriv; this.clock = opts.clock || (() => Date.now());
      this.blocks = [opts.genesis]; this.state = stateFromGenesis(opts.genesis); this.chainId = opts.genesis.chainId;
      this.endorsedAt = new Map(); this.alarms = []; this.outcomes = new Map(); this.behaviour = opts.behaviour || {};
    }
    tip() { return this.blocks[this.blocks.length - 1]; }
    leader(round) { return leaderFor(this.state, this.tip().height + 1, round || 0); }
    quorum() { return quorum(this.state); }
    /** Leader: builds a block from pending records, leaving out any that break a rule (with the reason). */
    async propose(records, round) {
      round = round || 0;
      const tip = this.tip(), child = this.state.fork(), keep = [], rejected = [];
      let t = new Date(this.clock()).toISOString(); if (t < tip.time) t = tip.time;
      const ctx = { chainId: this.chainId, height: tip.height + 1, blockTime: t };
      for (const r of records) {
        const res = await CT.apply(child, r, ctx);
        if (res.ok) { r.id = res.id; keep.push(r); } else rejected.push({ record: r, reason: res.reason });
      }
      const b = { chainId: this.chainId, height: tip.height + 1, prevHash: tip.hash, proposer: this.id, round, time: t, records: keep };
      b.merkleRoot = await merkleRoot(keep.map((r) => r.id)); b.hash = await blockHash(b); b.endorsements = [];
      return { block: b, rejected };
    }
    /** Endorser: checks everything, then signs. Refuses to sign two different blocks at one height. */
    async endorse(b) {
      if (this.behaviour.offline) return { ok: false, reason: "offline" };
      // one endorsement per (height, round): a round that failed to finish does not lock a node out of the next round
      const slot = b.height + ":" + b.round, prior = this.endorsedAt.get(slot);
      if (prior && prior !== b.hash && !this.behaviour.equivocate) return { ok: false, reason: "already endorsed a different block at this height and round" };
      if (!this.behaviour.endorseAnything) {
        const c = await checkBlock(this.state, this.tip(), b, { clock: this.clock });
        if (!c.ok) return { ok: false, reason: c.reason };
      }
      this.endorsedAt.set(slot, b.hash);
      return { ok: true, e: { node: this.id, sig: await PV.sign(this.key, endorsePart(b.chainId, b.height, b.hash)) } };
    }
    /** Appends a final block (enough valid endorsements, every rule passed). Raises a fork alarm on a conflict. */
    async accept(b) {
      if (this.behaviour.offline) return { ok: false, reason: "offline" };
      const have = this.blocks[b.height];
      if (have) {
        if (have.hash === b.hash) return { ok: true, duplicate: true };
        const signers = await validEndorsers(this.stateAt ? this.stateAt(b.height - 1) : this.state, b);
        if (signers.size >= this.quorum()) {
          const both = have.endorsements.map((e) => e.node).filter((n) => signers.has(n));
          this.alarms.push({ type: "fork", height: b.height, hashes: [have.hash, b.hash], equivocators: both, evidence: { a: have.endorsements, b: b.endorsements } });
        }
        return { ok: false, reason: "conflicts with block " + b.height + " already held", fork: true };
      }
      const signers = await validEndorsers(this.state, b);
      if (signers.size < this.quorum()) return { ok: false, reason: `only ${signers.size} valid endorsement(s); ${this.quorum()} needed` };
      const c = await checkBlock(this.state, this.tip(), b, {});
      if (!c.ok) return { ok: false, reason: c.reason };
      c.child.commit(); this.blocks.push(b);
      c.results.forEach((r) => { if (r.outcome) this.outcomes.set(r.id, r.outcome); });
      return { ok: true };
    }
  }

  /** Full independent check of a chain by anyone who knows the genesis block's hash: structure, endorsements (with the
   *  keys in force at each height), Merkle roots and every rule replayed in order. */
  async function verifyChain(blocks, pinnedGenesisHash) {
    const g = blocks[0];
    if (!g || g.height !== 0 || await blockHash(g) !== g.hash || g.hash !== pinnedGenesisHash) return { ok: false, at: 0, reason: "genesis block does not match the pinned hash" };
    if (await merkleRoot(g.records.map((r) => r.id)) !== g.merkleRoot) return { ok: false, at: 0, reason: "genesis Merkle root" };
    const st = stateFromGenesis(g);
    for (let i = 1; i < blocks.length; i++) {
      const b = blocks[i], signers = await validEndorsers(st, b);
      if (signers.size < quorum(st)) return { ok: false, at: i, reason: `block ${i}: ${signers.size} valid endorsement(s), ${quorum(st)} needed` };
      const c = await checkBlock(st, blocks[i - 1], b, {});
      if (!c.ok) return { ok: false, at: i, reason: `block ${i}: ${c.reason}` };
      c.child.commit();
    }
    return { ok: true, height: blocks.length - 1, head: blocks[blocks.length - 1].hash, state: st };
  }

  /** An inclusion receipt: lets anyone with the node public keys check one record without the rest of the ledger. */
  async function receipt(block, recordId) {
    const ids = block.records.map((r) => r.id), i = ids.indexOf(recordId);
    if (i < 0) return null;
    return { recordId, path: await merkleProof(ids, i), header: headerOf(block), hash: block.hash, endorsements: block.endorsements.slice() };
  }
  /** Checks a receipt: record in the Merkle root, root in the header, header endorsed by a majority of the given keys. */
  async function checkReceipt(rc, nodePubs) {
    if (await PV.sha256Hex(PV.canon(rc.header)) !== rc.hash) return { ok: false, reason: "header does not match its hash" };
    if (!(await verifyProof(rc.recordId, rc.path, rc.header.merkleRoot))) return { ok: false, reason: "record is not in this block" };
    const ok = new Set();
    for (const e of rc.endorsements) if (nodePubs[e.node] && !ok.has(e.node) && await PV.verify(nodePubs[e.node], endorsePart(rc.header.chainId, rc.header.height, rc.hash), e.sig)) ok.add(e.node);
    const need = Math.floor(Object.keys(nodePubs).length / 2) + 1;
    return ok.size >= need ? { ok: true, endorsers: [...ok] } : { ok: false, reason: `${ok.size} valid endorsement(s); ${need} needed` };
  }

  /* ---------- records ---------- */
  /** Makes a signed record. signers: [{org, priv}] (two for governance records). */
  async function makeRecord(chainId, type, org, body, signers, time) {
    const r = { type, org, nonce: PV.newSalt(), time: time || new Date().toISOString(), body };
    const part = CT.signedPart(chainId, r);
    r.sigs = await Promise.all(signers.map(async (s) => ({ org: s.org, sig: await PV.sign(s.priv, part) })));
    r.id = await CT.recordId(chainId, r);
    return r;
  }

  /* ---------- three nodes in one place (the browser demonstrator and the unit tests) ----------
   * NOT a distributed system: the nodes share one process, one clock and one administrator. It shows the rules,
   * signatures, proofs and tamper detection. The separate-process network is tools/ledger_node.js. */
  class LocalNetwork {
    static async create(opts) {
      opts = opts || {};
      const chainId = opts.chainId || "radsentinel-demo-1";
      const orgDefs = opts.orgs || [["HA", "Hospital A (radiology)", "nA"], ["HB", "Hospital B (referrer)", "nB"], ["AU", "Independent auditor", "nC"]];
      const orgKeys = {}, nodeKeys = {}, orgs = {}, nodes = {};
      for (const [org, name, node] of orgDefs) {
        orgKeys[org] = await PV.newKeyPair(); nodeKeys[node] = await PV.newKeyPair();
        orgs[org] = { name, pub: orgKeys[org].pub }; nodes[node] = { org, endorsePub: nodeKeys[node].pub };
      }
      const g = await makeGenesis(chainId, orgs, nodes, opts.artefacts || [], opts.genesisTime);
      const net = new LocalNetwork();
      Object.assign(net, { chainId, genesis: g, orgKeys, nodeKeys, orgDefs, nodes: {}, log: [] });
      for (const [org, , node] of orgDefs) net.nodes[node] = new LedgerNode({ id: node, org, endorsePriv: nodeKeys[node].priv, genesis: JSON.parse(JSON.stringify(g)), clock: opts.clock });
      return net;
    }
    signer(org) { return { org, priv: this.orgKeys[org].priv }; }
    record(type, org, body, extraOrg) { return makeRecord(this.chainId, type, org, body, [this.signer(org)].concat(extraOrg ? [this.signer(extraOrg)] : [])); }
    nodePubs() { const st = this.anyLive().state; const o = {}; activeNodes(st).forEach((n) => { o[n] = st.get("nodes", n).endorsePub; }); return o; }
    anyLive() { return Object.values(this.nodes).find((n) => !n.behaviour.offline); }
    /** Runs one round of the protocol: leader proposes, others endorse, block is finalised and given to every node. */
    async submit(records) {
      const t0 = Date.now();
      for (let round = 0; round <= MAX_ROUND; round++) {
        const ref = this.anyLive(), leaderId = ref.leader(round), leader = this.nodes[leaderId];
        if (!leader || leader.behaviour.offline) continue; // silent leader: next round
        const { block, rejected } = await leader.propose(records, round);
        const own = await leader.endorse(block);
        if (!own.ok) continue; // the leader already signed something else in this slot: move to the next round
        block.endorsements.push(own.e);
        const refusals = [];
        for (const n of Object.values(this.nodes)) {
          if (n === leader) continue;
          const r = await n.endorse(block);
          if (r.ok) block.endorsements.push(r.e); else refusals.push({ node: n.id, reason: r.reason });
        }
        if (block.endorsements.length < leader.quorum()) {
          const live = Object.values(this.nodes).filter((x) => !x.behaviour.offline).length;
          if (live < leader.quorum()) return { ok: false, reason: "not enough nodes online to finalise a block", refusals, rejected };
          if (round < MAX_ROUND) continue;
          return { ok: false, reason: "not enough endorsements", refusals, rejected };
        }
        const acc = {};
        for (const n of Object.values(this.nodes)) acc[n.id] = await n.accept(block);
        const res = { ok: true, block, rejected, refusals, accepted: acc, ms: Date.now() - t0, round };
        this.log.push({ height: block.height, n: block.records.length, rejected: rejected.length, round });
        return res;
      }
      return { ok: false, reason: "no live leader" };
    }
    outcome(id) { return this.anyLive().outcomes.get(id); }
  }

  const api = { merkleRoot, merkleProof, verifyProof, makeGenesis, stateFromGenesis, blockHash, headerOf, endorsePart, LedgerNode, verifyChain, receipt, checkReceipt, makeRecord, LocalNetwork, activeNodes, quorum, leaderFor, checkBlock, validEndorsers, ZERO, SKEW_MS };
  global.RadLedger = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
