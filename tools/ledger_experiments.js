#!/usr/bin/env node
/* ledger_experiments.js - the measurements reported in the v3.0 journal paper. Writes data/ledger/experiment_results.json.
 *
 *   npm install && python tools/make_ledger_variants.py variants && node tools/ledger_experiments.js [--only e1,e5]
 *
 *  E1 image integrity     file and pixel fingerprints against 1,000+ generated changes (PNG, JPEG, DICOM)
 *  E2 report verification one-character edits, FHIR field edits, harmless re-formatting, versions
 *  E3 model provenance    each of the five artefacts changed, unapproved and retired (rollback) versions
 *  E4 consent             8 cases x 20 repeats in one process; withdrawal/access races on the 3-process network
 *  E5 node faults         on the 3-process network: node down, bad key, malicious node, colluding pair,
 *                         equivocation, stale block, replay, partition, clock skew, key rotation
 *  E6 performance         hashing, signing, Merkle proofs, latency and throughput, ledger growth, verification time
 *  E7 privacy             unlinkability, what is in clear on the ledger, what erasure removes and what it leaves
 *  E8 baselines           central log, single-organisation hash chain, signed manifest, 3-node ledger: attacks and costs
 *
 * Everything uses made-up studies and the public demo images. Results are measured on this machine; the environment
 * (CPU, Node version) is recorded with them.
 */
"use strict";
const fs = require("fs"), path = require("path"), os = require("os"), cp = require("child_process"), http = require("http"), crypto = require("crypto");
const PV = require("../js/provenance.js"), CT = require("../js/contracts.js"), LG = require("../js/ledger.js"), { Lifecycle, artefactHashes } = require("../js/lifecycle.js");
const RA = require("../js/radiology.js"), dicomParser = require("../js/vendor/dicom-parser/dicomParser.min.js");
const { PNG } = require("pngjs"), jpeg = require("jpeg-js");
const ROOT = path.join(__dirname, ".."), RUNS = path.join(ROOT, "data/ledger/_runs"), OUTF = path.join(ROOT, "data/ledger/experiment_results.json");
const only = (process.argv.indexOf("--only") > 0 ? process.argv[process.argv.indexOf("--only") + 1] : "e1,e2,e3,e4,e5,e6,e7,e8").split(",");
const R = fs.existsSync(OUTF) ? JSON.parse(fs.readFileSync(OUTF, "utf8")) : {};
const save = () => { fs.mkdirSync(path.dirname(OUTF), { recursive: true }); fs.writeFileSync(OUTF, JSON.stringify(R, null, 1)); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const now = () => Number(process.hrtime.bigint()) / 1e6;
let seed = 20261213; const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; }; const ri = (n) => Math.floor(rnd() * n);
const sum = (a) => a.reduce((s, x) => s + x, 0);
function describe(a) {
  const s = a.slice().sort((x, y) => x - y), q = (p) => s[Math.min(s.length - 1, Math.max(0, Math.round(p * (s.length - 1))))];
  const m = sum(s) / s.length, sd = Math.sqrt(sum(s.map((x) => (x - m) ** 2)) / Math.max(1, s.length - 1));
  return { n: s.length, mean: +m.toFixed(3), sd: +sd.toFixed(3), ci95: [+(m - 1.96 * sd / Math.sqrt(s.length)).toFixed(3), +(m + 1.96 * sd / Math.sqrt(s.length)).toFixed(3)], median: +q(0.5).toFixed(3), p25: +q(0.25).toFixed(3), p75: +q(0.75).toFixed(3), p95: +q(0.95).toFixed(3), min: +s[0].toFixed(3), max: +s[s.length - 1].toFixed(3) };
}
const rate = (k, n) => { const w = RA.wilson(k, n); return { k, n, pct: +(100 * k / n).toFixed(2), ci95: [+(100 * w[0]).toFixed(1), +(100 * w[1]).toFixed(1)] }; };
const H = (b) => crypto.createHash("sha256").update(b).digest("hex");
const log = (...a) => console.log(...a);

/* ---------- image helpers ---------- */
const pngRead = (buf) => { const p = PNG.sync.read(buf); return { rgba: p.data, w: p.width, h: p.height }; };
const pngWrite = (im, o) => PNG.sync.write(Object.assign(new PNG({ width: im.w, height: im.h }), { data: Buffer.from(im.rgba) }), o || {});
const jpgRead = (buf) => { const r = jpeg.decode(buf, { useTArray: true, formatAsRGBA: true, maxMemoryUsageInMB: 1024 }); return { rgba: r.data, w: r.width, h: r.height }; };
const jpgWrite = (im, q) => Buffer.from(jpeg.encode({ data: Buffer.from(im.rgba), width: im.w, height: im.h }, q).data);
function pixelDigestOf(buf, name) {
  try {
    if (/\.dcm$/.test(name)) { const u8 = new Uint8Array(buf), ds = dicomParser.parseDicom(u8); return ds.elements.x7fe00010 && ds.elements.x7fe00010.encapsulatedPixelData ? null : H(Buffer.from(PV.pixelsFromDicom(u8, dicomParser))); }
    const im = /\.png$/.test(name) ? pngRead(buf) : jpgRead(buf);
    return H(Buffer.from(PV.pixelsFromRGBA(im.rgba, im.w, im.h)));
  } catch (e) { return null; }
}
const crcTable = (() => { const t = new Int32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c; } return t; })();
const crc32 = (b) => { let c = -1; for (const x of b) c = crcTable[(c ^ x) & 255] ^ (c >>> 8); return (c ^ -1) >>> 0; };
function pngAddText(buf, key, val) { // insert a tEXt chunk before IEND (metadata only)
  const data = Buffer.concat([Buffer.from(key, "latin1"), Buffer.from([0]), Buffer.from(val, "latin1")]), type = Buffer.from("tEXt");
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([type, data])));
  const iend = buf.length - 12; return Buffer.concat([buf.slice(0, iend), len, type, data, crc, buf.slice(iend)]);
}
function jpgAddComment(buf, text) { const t = Buffer.from(text), seg = Buffer.alloc(4); seg.writeUInt16BE(0xfffe, 0); seg.writeUInt16BE(t.length + 2, 2); return Buffer.concat([buf.slice(0, 2), seg, t, buf.slice(2)]); }
const samePixels = (a, b) => a && b && a.w === b.w && a.h === b.h && Buffer.compare(Buffer.from(a.rgba), Buffer.from(b.rgba)) === 0;
const rotate90 = (im) => { const o = new Uint8Array(im.rgba.length); for (let y = 0; y < im.h; y++) for (let x = 0; x < im.w; x++) { const s = (y * im.w + x) * 4, d = (x * im.h + (im.h - 1 - y)) * 4; o.set(im.rgba.subarray(s, s + 4), d); } return { rgba: o, w: im.h, h: im.w }; };

/* ================= E1 image integrity ================= */
async function e1() {
  log("E1 image integrity...");
  const rows = [];
  const add = (src, kind, truth, buf, name, orig) => {
    const fd = H(buf), pd = pixelDigestOf(buf, name);
    rows.push({ src, kind, contentChanged: truth, fileFlagged: fd !== orig.file, pixelFlagged: pd === null || pd !== orig.pixel, unreadable: pd === null });
  };
  const pngs = ["nih_00000001_000.png", "nih_00027426_000.png", "nih_pair_before_00003610_000.png", "nih_pair_after_00003610_022.png"];
  for (const f of pngs) {
    const buf = fs.readFileSync(path.join(ROOT, "data/imaging/demo", f)), im = pngRead(buf), orig = { file: H(buf), pixel: pixelDigestOf(buf, f) };
    for (let i = 0; i < 100; i++) { const c = { rgba: new Uint8Array(im.rgba), w: im.w, h: im.h }, k = ri(im.w * im.h) * 4, d = c.rgba[k] < 255 ? 1 : -1; for (let j = 0; j < 3; j++) c.rgba[k + j] += d; add(f, "pixel edit (one pixel, +/-1 grey level)", true, pngWrite(c), f, orig); }
    for (let i = 0; i < 8; i++) { const cut = 1 + i, c = { rgba: im.rgba.slice(cut * im.w * 4), w: im.w, h: im.h - cut }; add(f, "crop", true, pngWrite(c), f, orig); }
    let r = im; for (let i = 0; i < 3; i++) { r = rotate90(r); add(f, "rotate 90/180/270", true, pngWrite(r), f, orig); }
    for (const lvl of [0, 3, 6, 9]) for (const ft of [0, 1, 4]) add(f, "lossless re-encode (PNG)", false, pngWrite(im, { deflateLevel: lvl, filterType: ft }), f, orig);
    for (let i = 0; i < 6; i++) add(f, "metadata added (PNG text chunk)", false, pngAddText(buf, "Comment", "re-exported by PACS " + i), f, orig);
    for (let i = 0; i < 60; i++) { const b = Buffer.from(buf), k = 33 + ri(b.length - 45); b[k] ^= 1 << ri(8); let truth; try { truth = !samePixels(pngRead(b), im); } catch (e) { truth = true; } add(f, "bit flip anywhere in file", truth, b, f, orig); }
    for (const q of [98, 95, 90, 80, 70]) add(f, "lossy JPEG re-encode", true, jpgWrite(im, q), f.replace(".png", ".jpg"), orig);
    log("  ", f, rows.length);
  }
  { const f = "padchest_16747_3_1.jpg", buf = fs.readFileSync(path.join(ROOT, "data/imaging/demo", f)), im = jpgRead(buf), orig = { file: H(buf), pixel: pixelDigestOf(buf, f) };
    for (let i = 0; i < 10; i++) add(f, "metadata added (JPEG comment)", false, jpgAddComment(buf, "exported " + i), f, orig);
    for (const q of [99, 95, 90, 85, 75]) add(f, "lossy JPEG re-encode", true, jpgWrite(im, q), f, orig);
    for (let i = 0; i < 40; i++) { const b = Buffer.from(buf), k = 700 + ri(b.length - 710); b[k] ^= 1 << ri(8); let truth; try { truth = !samePixels(jpgRead(b), im); } catch (e) { truth = true; } add(f, "bit flip anywhere in file", truth, b, f, orig); }
    for (let i = 0; i < 20; i++) { const c = { rgba: new Uint8Array(im.rgba), w: im.w, h: im.h }, k = ri(im.w * im.h) * 4; for (let j = 0; j < 3; j++) c.rgba[k + j] ^= 8; add(f, "pixel edit then JPEG re-encode", true, jpgWrite(c, 95), f, orig); }
  }
  // DICOM variants made by tools/make_ledger_variants.py
  const vdir = path.join(RUNS, "dicom_variants"), man = JSON.parse(fs.readFileSync(path.join(vdir, "manifest.json"), "utf8"));
  const src = fs.readFileSync(path.join(ROOT, "tests/fixtures/ledger/cxr_u16.dcm")), orig = { file: H(src), pixel: pixelDigestOf(src, "x.dcm") };
  const origPx = Buffer.from(PV.pixelsFromDicom(new Uint8Array(src), dicomParser));
  for (const v of man) {
    const b = fs.readFileSync(path.join(vdir, v.file));
    let truth = v.pixelChange;
    if (truth === null) { try { truth = Buffer.compare(Buffer.from(PV.pixelsFromDicom(new Uint8Array(b), dicomParser)), origPx) !== 0; } catch (e) { truth = true; } }
    add("cxr_u16.dcm", "DICOM: " + v.kind, truth, b, v.file, orig);
  }
  // summary
  const kinds = {}; rows.forEach((r) => { const k = kinds[r.kind] || (kinds[r.kind] = { n: 0, contentChanged: 0, fileFlagged: 0, pixelFlagged: 0, unreadable: 0 }); k.n++; k.contentChanged += r.contentChanged ? 1 : 0; k.fileFlagged += r.fileFlagged ? 1 : 0; k.pixelFlagged += r.pixelFlagged ? 1 : 0; k.unreadable += r.unreadable ? 1 : 0; });
  const real = rows.filter((r) => r.contentChanged), benign = rows.filter((r) => !r.contentChanged);
  R.e1 = { total: rows.length, byKind: kinds,
    realChanges: { n: real.length, fileDetected: rate(real.filter((r) => r.fileFlagged).length, real.length), pixelDetected: rate(real.filter((r) => r.pixelFlagged).length, real.length) },
    harmlessChanges: { n: benign.length, fileFlagged: rate(benign.filter((r) => r.fileFlagged).length, benign.length), pixelFalseAlarm: rate(benign.filter((r) => r.pixelFlagged).length, benign.length) },
    bitFlipsWithNoPixelChange: rows.filter((r) => /bit flip/.test(r.kind) && !r.contentChanged).length };
  log("  E1:", JSON.stringify(R.e1.realChanges), JSON.stringify(R.e1.harmlessChanges));
  // save a sample for the cross-implementation check (Python and the browser)
  const xd = path.join(RUNS, "xcheck"); fs.mkdirSync(xd, { recursive: true });
  const nihb = fs.readFileSync(path.join(ROOT, "data/imaging/demo/nih_00000001_000.png")), nim = pngRead(nihb), pad = fs.readFileSync(path.join(ROOT, "data/imaging/demo/padchest_16747_3_1.jpg"));
  const xs = { "nih.png": nihb, "nih_reencoded.png": pngWrite(nim, { deflateLevel: 9, filterType: 4 }), "nih_meta.png": pngAddText(nihb, "Comment", "x"), "nih_q95.jpg": jpgWrite(nim, 95), "nih_q75.jpg": jpgWrite(nim, 75), "padchest.jpg": pad, "padchest_q90.jpg": jpgWrite(jpgRead(pad), 90), "cxr_u16.dcm": src, "cxr_u16_implicit.dcm": fs.readFileSync(path.join(vdir, "ts_implicit.dcm")), "cxr_u16_hdr.dcm": fs.readFileSync(path.join(vdir, "hdr_00.dcm")) };
  const js = {}; for (const [k, b] of Object.entries(xs)) { fs.writeFileSync(path.join(xd, k), b); js[k] = { file: H(b), pixel: pixelDigestOf(b, k) }; }
  const py = JSON.parse(cp.execFileSync("python3", [path.join(ROOT, "tools/make_ledger_variants.py"), "digest", ...Object.keys(xs).map((k) => path.join(xd, k))]).toString());
  const rs = Object.keys(xs).map((k) => ({ file: k, fileSame: js[k].file === py[k].file, pixelSame: js[k].pixel === py[k].pixel }));
  fs.writeFileSync(path.join(xd, "js_digests.json"), JSON.stringify(js, null, 1));
  R.e1.crossImplementation = { pairs: "Node (pngjs, jpeg-js, dicomParser) vs Python (Pillow/libjpeg, pydicom)", rows: rs };
  log("  cross-implementation:", rs.map((r) => `${r.file}:${r.pixelSame ? "same" : "DIFF"}`).join(" "));
  save();
}

/* ================= E2 report verification ================= */
async function e2() {
  log("E2 reports...");
  const reports = [
    "EXAMINATION: Chest X-ray PA.\nFINDINGS: The heart is enlarged (cardiothoracic ratio about 0.58). Small left pleural effusion. No pneumothorax.\nIMPRESSION: Cardiomegaly with a small left pleural effusion.\nRECOMMENDATIONS: Clinical correlation; echocardiogram if not recent.",
    "EXAMINATION: Chest X-ray AP portable.\nFINDINGS: Right upper zone opacity, likely consolidation. No effusion. Lines and tubes in satisfactory position.\nIMPRESSION: Right upper zone consolidation.\nRECOMMENDATIONS: Follow-up radiograph in 6 weeks to confirm resolution.",
    "EXAMINATION: Chest X-ray PA.\nFINDINGS: Lungs clear. Heart size normal. No pleural effusion or pneumothorax.\nIMPRESSION: Normal chest radiograph.",
  ];
  const fhir = (t) => ({ resourceType: "DiagnosticReport", status: "final", code: { coding: [{ system: "http://loinc.org", code: "36554-4" }] }, conclusion: t.split("IMPRESSION: ")[1].split("\n")[0], effectiveDateTime: "2026-12-13T10:00:00Z", performer: [{ reference: "Practitioner/rad_pseudonym_01" }] });
  const salt = PV.newSalt(), commitT = async (t) => PV.commit("content", await PV.sha256Hex(PV.canonReportText(t)), salt), commitF = async (f) => PV.commit("fhir", await PV.sha256Hex(PV.canon(f)), salt);
  let edits = 0, det = 0, benign = 0, benOk = 0, fe = 0, fdet = 0, fb = 0, fbOk = 0;
  for (const t of reports) {
    const c0 = await commitT(t);
    for (let i = 0; i < 100; i++) { // one visible character changed
      let k; do { k = ri(t.length); } while (/\s/.test(t[k]));
      const repl = t[k] === "e" ? "a" : t[k] === "." ? "," : t[k] === "0" ? "8" : t[k] === t[k].toUpperCase() ? t[k].toLowerCase() === t[k] ? "x" : t[k].toLowerCase() : t[k].toUpperCase();
      const t2 = t.slice(0, k) + repl + t.slice(k + 1); if (t2 === t) continue; edits++; if (await commitT(t2) !== c0) det++;
    }
    const harmless = [t.replace(/\n/g, "\r\n"), t.replace(/\n/g, "  \n") + "   ", "\n\n" + t + "\n\n", t.normalize("NFD"), t.replace(/\n/g, "\r"), t.split("\n").map((l) => l + "\t").join("\n")];
    for (const h of harmless) { benign++; if (await commitT(h) === c0) benOk++; }
    const f = fhir(t), f0 = await commitF(f);
    const edits2 = [(x) => { x.status = "amended"; }, (x) => { x.conclusion += "."; }, (x) => { x.code.coding[0].code = "24627-2"; }, (x) => { x.effectiveDateTime = "2026-12-13T10:00:01Z"; }, (x) => { x.performer[0].reference = "Practitioner/rad_pseudonym_02"; }];
    for (let i = 0; i < 20; i++) { const x = JSON.parse(JSON.stringify(f)); edits2[i % 5](x); fe++; if (await commitF(x) !== f0) fdet++; }
    const reorder = JSON.parse(JSON.stringify(f, Object.keys(f).reverse())); fb++; if (await commitF(reorder) === f0) fbOk++;
    const spaced = JSON.parse(JSON.stringify(f, null, 4)); fb++; if (await commitF(spaced) === f0) fbOk++;
  }
  R.e2 = { textEdits: rate(det, edits), harmlessTextReformatting: rate(benOk, benign), fhirFieldEdits: rate(fdet, fe), harmlessFhirReordering: rate(fbOk, fb),
    covered: { radiologistSignature: ["content commitment (canonical text)", "FHIR resource commitment (canonical JSON)", "image and analysis record ids", "report version and the version it replaces", "signer certificate id", "signedAt (locally asserted)", "chain id"], notCovered: ["PDF bytes (a PDF is a rendering; re-exporting it changes bytes but not the verified content)", "fonts and layout"] } };
  log("  E2:", JSON.stringify(R.e2.textEdits), JSON.stringify(R.e2.harmlessTextReformatting), JSON.stringify(R.e2.fhirFieldEdits));
  save();
}

/* ================= E3 model provenance (in one process) ================= */
async function e3() {
  log("E3 model provenance...");
  const arts = await artefactHashes(JSON.parse(fs.readFileSync(path.join(ROOT, "data/imaging/versions.json"), "utf8")));
  const net = await LG.LocalNetwork.create({ artefacts: arts.list }), L = new Lifecycle(net);
  const tok = PV.newToken(); await L.consent("HA", tok, { purpose: "care", recipients: ["HA"] });
  const im = await L.anchorImage("HA", tok, { fileBytes: new Uint8Array([1, 2, 3]), pixelBytes: new Uint8Array([4, 5]) });
  const res = { decision: "drafted" }, base = await L.anchorAnalysis("HA", tok, im.id, res, arts.byKind);
  const rows = [];
  for (const k of CT.ARTEFACT_KINDS) {
    const newH = H("new " + k), a2 = Object.assign({}, arts.byKind, { [k]: newH });
    const unapproved = await L.anchorAnalysis("HA", tok, im.id, res, a2);
    const appr = await L._one(await net.record("ARTEFACT_APPROVE", "HA", { kind: k, version: k + "-1.1", hash: newH }, "AU"));
    const after = await L.anchorAnalysis("HA", tok, im.id, res, a2);
    const cites = after.ok && L.find(after.id).record.body.artefacts[k] === newH;
    const oldOk = (await L.verifyItem(base.id, "result", await PV.sha256Hex(PV.canon(res)))).ok && L.find(base.id).record.body.artefacts[k] === arts.byKind[k];
    const ret = await L._one(await net.record("ARTEFACT_RETIRE", "HA", { hash: arts.byKind[k] }, "HB"));
    const rollback = await L.anchorAnalysis("HA", tok, im.id, res, Object.assign({}, a2, { [k]: arts.byKind[k] }));
    const wrongKind = await L.anchorAnalysis("HA", tok, im.id, res, Object.assign({}, a2, { [k]: a2[k === "mdl" ? "thr" : "mdl"] }));
    rows.push({ artefact: k, unapprovedRefused: !unapproved.ok, approvedByTwoOrgs: appr.ok, newAnalysisCitesNewVersion: cites, oldAnalysisStillVerifies: oldOk, retiredByTwoOrgs: ret.ok, rollbackRefused: !rollback.ok, wrongKindRefused: !wrongKind.ok });
    // restore for the next artefact: approve original again under a new version label is not allowed (same hash), so keep a2 as current
    arts.byKind[k] = newH;
  }
  R.e3 = { rows, allPassed: rows.every((r) => Object.values(r).every((v) => v === true || typeof v === "string")) };
  log("  E3 all passed:", R.e3.allPassed); save();
}

/* ================= the 3-process network ================= */
async function startNetwork(name, opts) {
  opts = opts || {};
  const dir = path.join(RUNS, name); fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true });
  const defs = [["HA", "Hospital A (radiology)", "nA", 7101], ["HB", "Hospital B (referrer)", "nB", 7102], ["AU", "Independent auditor", "nC", 7103]].map((d) => d.slice(0, 3).concat([d[3] + (opts.portOffset || 0)]));
  const orgKeys = {}, nodeKeys = {}, orgs = {}, nodes = {};
  for (const [org, nm, node] of defs) { orgKeys[org] = await PV.newKeyPair(); nodeKeys[node] = await PV.newKeyPair(); orgs[org] = { name: nm, pub: orgKeys[org].pub }; nodes[node] = { org, endorsePub: nodeKeys[node].pub }; }
  const arts = await artefactHashes(JSON.parse(fs.readFileSync(path.join(ROOT, "data/imaging/versions.json"), "utf8")));
  const g = await LG.makeGenesis("radsentinel-net-" + name, orgs, nodes, arts.list);
  fs.writeFileSync(path.join(dir, "genesis.json"), JSON.stringify(g));
  const url = (p) => "http://127.0.0.1:" + p, procs = {};
  for (const [org, , node, port] of defs) {
    const nd = path.join(dir, node); fs.mkdirSync(nd);
    fs.writeFileSync(path.join(nd, "key.json"), JSON.stringify(nodeKeys[node].privJwk), { mode: 0o600 });
    fs.writeFileSync(path.join(nd, "config.json"), JSON.stringify({ id: node, org, genesis: path.join(dir, "genesis.json"), peers: Object.fromEntries(defs.filter((d) => d[2] !== node).map((d) => [d[2], url(d[3])])) }));
  }
  const spawn = (node) => new Promise((resolve) => {
    const d = defs.find((x) => x[2] === node);
    const p = cp.spawn(process.execPath, [path.join(ROOT, "tools/ledger_node.js"), "--dir", path.join(dir, node), "--port", String(d[3]), "--timeout-ms", String(opts.timeoutMs || 600)], { stdio: ["ignore", "pipe", "inherit"] });
    p.stdout.on("data", (b) => { if (/ready/.test(b.toString())) resolve(p); });
    procs[node] = p;
  });
  for (const [, , node] of defs) await spawn(node);
  const chainId = g.chainId, signer = (org) => ({ org, priv: orgKeys[org].priv });
  const net = { dir, defs, g, chainId, orgKeys, nodeKeys, procs, spawn, url: (node) => url(defs.find((d) => d[2] === node)[3]),
    record: (type, org, body, extra) => LG.makeRecord(chainId, type, org, body, [signer(org)].concat(extra ? [signer(extra)] : [])),
    stop: () => Object.values(procs).forEach((p) => { try { p.kill("SIGKILL"); } catch (e) {} }) };
  return net;
}
function req(method, url, obj) {
  return new Promise((resolve) => {
    const data = obj ? Buffer.from(JSON.stringify(obj)) : null, u = new URL(url);
    const r = http.request({ hostname: u.hostname, port: u.port, path: u.pathname + u.search, method, headers: data ? { "content-type": "application/json", "content-length": data.length } : {}, timeout: 5000 }, (res) => { const ch = []; res.on("data", (c) => ch.push(c)); res.on("end", () => { try { resolve(JSON.parse(Buffer.concat(ch).toString())); } catch (e) { resolve(null); } }); });
    r.on("error", () => resolve(null)); r.on("timeout", () => { r.destroy(); resolve(null); }); if (data) r.write(data); r.end();
  });
}
const status = (net, node) => req("GET", net.url(node) + "/status");
async function waitIncluded(net, ids, nodes, timeoutMs) {
  const t0 = Date.now(), left = new Set(ids.map((id) => nodes.map((n) => n + "|" + id)).flat());
  while (left.size && Date.now() - t0 < (timeoutMs || 20000)) {
    for (const k of [...left]) { const [n, id] = k.split("|"); const o = await req("GET", net.url(n) + "/outcome?id=" + id); if (o && o.included) left.delete(k); }
    if (left.size) await sleep(3);
  }
  return left.size === 0;
}
async function waitSameHead(net, nodes, timeoutMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < (timeoutMs || 20000)) { const s = await Promise.all(nodes.map((n) => status(net, n))); if (s.every((x) => x && x.head === s[0].head)) return s[0]; await sleep(20); }
  return null;
}
const accessRec = (net, token, org) => net.record("ACCESS", org || "HA", { studyToken: token || "st_load", purpose: "care", scope: "image", requestNonce: PV.newSalt() });
async function latencyRun(net, n, nodes, submitTo) {
  const lat = [];
  for (let i = 0; i < n; i++) {
    const r = await accessRec(net), t0 = now();
    await req("POST", net.url(submitTo || ["nA", "nB", "nC"][i % 3]) + "/submit", { records: [r] });
    if (await waitIncluded(net, [r.id], nodes, 15000)) lat.push(now() - t0);
  }
  return lat;
}

/* ================= E4 consent ================= */
async function e4() {
  log("E4 consent...");
  const net = await LG.LocalNetwork.create(), L = new Lifecycle(net), cases = {};
  const tally = (k, okv) => { const c = cases[k] || (cases[k] = { n: 0, asExpected: 0 }); c.n++; if (okv) c.asExpected++; };
  for (let i = 0; i < 20; i++) {
    const t = PV.newToken(), past = new Date(Date.now() - 864e5).toISOString();
    const g = await L.consent("HA", t, { purpose: "care", recipients: ["HA"] });
    await L.consent("HA", t, { purpose: "research", recipients: ["HB"], scope: ["image"], expiry: past });
    tally("valid grant -> granted", (await L.access("HA", t, "care", "image")).outcome === "granted");
    tally("wrong purpose -> denied", /^denied/.test((await L.access("HA", t, "teaching", "image")).outcome));
    tally("wrong recipient -> denied", /recipient/.test((await L.access("HB", t, "care", "image")).outcome));
    tally("expired grant -> denied", /expired/.test((await L.access("HB", t, "research", "image")).outcome));
    tally("repeated request -> granted and logged again", (await L.access("HA", t, "care", "image")).outcome === "granted");
    const nonce = PV.newSalt(); await L.access("HA", t, "care", "image", nonce);
    tally("replayed request (same nonce) -> refused", !(await L.access("HA", t, "care", "image", nonce)).ok);
    const rec = await net.record("ACCESS", "HA", { studyToken: t, purpose: "care", scope: "image", requestNonce: PV.newSalt() }); await net.submit([rec]);
    tally("replayed record (same id) -> refused", (await net.submit([JSON.parse(JSON.stringify(rec))])).rejected.length === 1);
    await L.revoke("HA", g.consentId);
    tally("after withdrawal -> denied and recorded", /withdrawn/.test((await L.access("HA", t, "care", "image")).outcome));
    tally("after withdrawal -> new image refused", !(await L.anchorImage("HA", t, { fileBytes: new Uint8Array([i]), pixelBytes: new Uint8Array([i]) })).ok);
  }
  R.e4 = { inProcess: cases };
  // races on the 3-process network: withdrawal sent to one node and access to another at the same moment
  const net3 = await startNetwork("e4race");
  try {
    const race = { trials: 0, allNodesAgree: 0, granted: 0, denied: 0, consistentWithOrder: 0 };
    for (let i = 0; i < 20; i++) {
      const t = PV.newToken(), cid = "cons_" + PV.newSalt().slice(0, 12);
      const gr = await net3.record("CONSENT_GRANT", "HA", { consentId: cid, studyToken: t, subject: "patient", purpose: "care", recipients: ["HA"], scope: ["image"], formVersion: "f1", evidenceCommit: H("e" + i) });
      await req("POST", net3.url("nA") + "/submit", { records: [gr] }); await waitIncluded(net3, [gr.id], ["nA", "nB", "nC"]);
      const rv = await net3.record("CONSENT_REVOKE", "HA", { consentId: cid }), ac = await accessRec(net3, t);
      await Promise.all([req("POST", net3.url("nB") + "/submit", { records: [rv] }), req("POST", net3.url("nC") + "/submit", { records: [ac] })]);
      await waitIncluded(net3, [rv.id, ac.id], ["nA", "nB", "nC"]);
      const outs = await Promise.all(["nA", "nB", "nC"].map((n) => req("GET", net3.url(n) + "/outcome?id=" + ac.id)));
      const blocks = await req("GET", net3.url("nA") + "/blocks?from=1");
      let posR = null, posA = null; blocks.forEach((b) => b.records.forEach((r, j) => { if (r.id === rv.id) posR = [b.height, j]; if (r.id === ac.id) posA = [b.height, j]; }));
      const accessFirst = posA[0] < posR[0] || (posA[0] === posR[0] && posA[1] < posR[1]);
      race.trials++; if (outs.every((o) => o.outcome === outs[0].outcome)) race.allNodesAgree++;
      if (outs[0].outcome === "granted") race.granted++; else race.denied++;
      if ((outs[0].outcome === "granted") === accessFirst) race.consistentWithOrder++;
    }
    R.e4.race = race;
  } finally { net3.stop(); }
  log("  E4:", JSON.stringify(R.e4.race)); save();
}

/* ================= E5 node faults on the 3-process network ================= */
async function e5() {
  log("E5 faults...");
  const out = {}, all = ["nA", "nB", "nC"];
  let net = await startNetwork("e5");
  try {
    out.healthy = describe(await latencyRun(net, 60, all));
    // 1. one node down (process killed), then restarted: it catches up
    net.procs.nC.kill("SIGKILL"); await sleep(200);
    out.oneNodeDown = describe(await latencyRun(net, 60, ["nA", "nB"], "nA"));
    const tRe = now(); await net.spawn("nC"); const same = await waitSameHead(net, all, 30000);
    out.restartCatchUp = { caughtUp: !!same, ms: +(now() - tRe).toFixed(0), height: same && same.height };
    // 2. endorsements made with keys that are not on the ledger
    const s = await status(net, "nA"), blocks = await req("GET", net.url("nA") + "/blocks?from=" + s.height);
    const tip = blocks[0], rogue = await PV.newKeyPair();
    const fake = { chainId: net.chainId, height: tip.height + 1, prevHash: tip.hash, proposer: null, round: 0, time: new Date().toISOString(), records: [await accessRec(net)] };
    const st0 = LG.stateFromGenesis(net.g); fake.proposer = LG.leaderFor(st0, fake.height, 0);
    fake.merkleRoot = await LG.merkleRoot(fake.records.map((r) => r.id)); fake.hash = await LG.blockHash(fake);
    fake.endorsements = await Promise.all(["nA", "nB"].map(async (n) => ({ node: n, sig: await PV.sign(rogue.priv, LG.endorsePart(fake.chainId, fake.height, fake.hash)) })));
    const badKey = await Promise.all(all.map((n) => req("POST", net.url(n) + "/final", { block: fake })));
    out.invalidKey = { refusedByAll: badKey.every((r) => r && !r.ok), reasons: badKey.map((r) => r && r.reason) };
    // 3. one malicious node: proposes a rule-breaking block (an image for a study with no consent) and signs it
    const mal = Object.assign({}, fake, { records: [await net.record("IMAGE", "HC" in net.orgKeys ? "HC" : "HB", { studyToken: "st_none", canon: "rs-px-1", fileCommit: H("a"), pixelCommit: H("b") })] });
    mal.proposer = LG.leaderFor(st0, mal.height, 0); mal.merkleRoot = await LG.merkleRoot(mal.records.map((r) => r.id)); mal.hash = await LG.blockHash(mal);
    const malKey = await PV.importPriv(net.nodeKeys[mal.proposer].privJwk);
    mal.endorsements = [{ node: mal.proposer, sig: await PV.sign(malKey, LG.endorsePart(mal.chainId, mal.height, mal.hash)) }];
    const honest = all.filter((n) => n !== mal.proposer), er = await Promise.all(honest.map((n) => req("POST", net.url(n) + "/endorse", { block: mal })));
    out.maliciousNode = { node: mal.proposer, honestRefusedToEndorse: er.every((r) => r && !r.ok), reasons: er.map((r) => r && r.reason) };
    // 4. stale block and replayed record
    const old = (await req("GET", net.url("nA") + "/blocks?from=2"))[0];
    const st = await Promise.all(all.map((n) => req("POST", net.url(n) + "/endorse", { block: old })));
    out.staleBlock = { refusedByAll: st.every((r) => r && !r.ok), reasons: st.map((r) => r && r.reason) };
    const re = await req("POST", net.url("nB") + "/submit", { records: [old.records[0]] });
    out.replayedRecord = { queued: re.queued, ignored: re.queued === 0 };
    // 5. clock skew: one node 5 minutes fast
    await req("POST", net.url("nC") + "/fault", { skewMs: 300000 });
    out.clockSkewOneNode = describe(await latencyRun(net, 45, ["nA", "nB"], "nA"));
    const sk = await status(net, "nC"); out.clockSkewOneNode.skewedNodeRefusals = sk.stats.endorseRefused;
    await req("POST", net.url("nC") + "/fault", { skewMs: 0 }); await waitSameHead(net, all, 20000);
    // 6. partition: nC cut off from nA and nB in both directions, then healed
    await req("POST", net.url("nC") + "/fault", { isolate: ["nA", "nB"] }); await req("POST", net.url("nA") + "/fault", { isolate: ["nC"] }); await req("POST", net.url("nB") + "/fault", { isolate: ["nC"] });
    out.partitionMajoritySide = describe(await latencyRun(net, 45, ["nA", "nB"], "nA"));
    const iso = await status(net, "nC"), maj = await status(net, "nA");
    const isoRec = await accessRec(net); await req("POST", net.url("nC") + "/submit", { records: [isoRec] }); await sleep(2000);
    const isoS = await status(net, "nC");
    out.partitionMinoritySide = { heightBehind: maj.height - iso.height, couldFinaliseAlone: isoS.height > iso.height };
    const tHeal = now(); for (const n of all) await req("POST", net.url(n) + "/fault", { isolate: [] });
    const healed = await waitSameHead(net, all, 30000); out.partitionHeal = { rejoined: !!healed, ms: +(now() - tHeal).toFixed(0) };
    out.partitionHeal.queuedRecordFinalisedAfterHeal = await waitIncluded(net, [isoRec.id], all, 20000);
    // 7. key rotation while running
    const nk = await PV.newKeyPair(), rot = await net.record("ROTATE_KEY", "HB", { node: "nB", endorsePub: nk.pub }, "AU");
    await req("POST", net.url("nA") + "/submit", { records: [rot] }); await waitIncluded(net, [rot.id], all);
    fs.writeFileSync(path.join(net.dir, "nB", "key.json"), JSON.stringify(nk.privJwk)); net.nodeKeys.nB = nk;
    net.procs.nB.kill("SIGKILL"); await sleep(100); await net.spawn("nB");
    out.keyRotation = describe(await latencyRun(net, 30, all));
    const chain = [net.g].concat(await req("GET", net.url("nA") + "/blocks?from=1"));
    const v = await LG.verifyChain(chain, net.g.hash);
    out.keyRotation.fullChainVerifies = v.ok; out.keyRotation.blocks = chain.length - 1;
    out.keyRotation.note = "nB restarted with the new key file; later blocks verify against the rotated key";
    // 8. equivocation: one node signs two different blocks for the same slot; both honest nodes each endorse one
    const s8 = await status(net, "nA"), t8 = (await req("GET", net.url("nA") + "/blocks?from=" + s8.height))[0];
    const stNow = v.state, h8 = t8.height + 1;
    let rd = 0; while (LG.leaderFor(stNow, h8, rd) === undefined) rd++;
    rd = 5; const ld = LG.leaderFor(stNow, h8, rd), others = all.filter((n) => n !== ld), ldKey = await PV.importPriv(net.nodeKeys[ld].privJwk);
    const mk = async (rec) => { const b = { chainId: net.chainId, height: h8, prevHash: t8.hash, proposer: ld, round: rd, time: new Date().toISOString(), records: [rec] }; b.merkleRoot = await LG.merkleRoot([rec.id]); b.hash = await LG.blockHash(b); b.endorsements = [{ node: ld, sig: await PV.sign(ldKey, LG.endorsePart(b.chainId, b.height, b.hash)) }]; return b; };
    // stop the real leaders from finishing this height while we test: nothing is in the mempools now
    const b1 = await mk(await accessRec(net)), b2 = await mk(await accessRec(net));
    const e1 = await req("POST", net.url(others[0]) + "/endorse", { block: b1 }), e2 = await req("POST", net.url(others[1]) + "/endorse", { block: b2 });
    if (e1 && e1.ok) b1.endorsements.push(e1.e); if (e2 && e2.ok) b2.endorsements.push(e2.e);
    await req("POST", net.url(others[0]) + "/final", { block: b1 });
    const fk = await req("POST", net.url(others[0]) + "/final", { block: b2 });
    const al = await status(net, others[0]);
    out.equivocation = { doubleSigner: ld, bothBlocksGotTwoEndorsements: b1.endorsements.length === 2 && b2.endorsements.length === 2, conflictRefused: !!(fk && !fk.ok), alarmNamesDoubleSigner: al.alarms.some((a) => a.type === "fork" && a.equivocators.includes(ld)) };
    // 9. two colluding nodes: they finalise a rule-breaking block; the honest node refuses it and stops following them
    await waitSameHead(net, all, 20000);
    const s9 = await status(net, others[1]), t9 = (await req("GET", net.url(others[1]) + "/blocks?from=" + s9.height))[0];
    const col = [others[0], ld], hon = others[1];
    let r9 = 0; while (LG.leaderFor(stNow, t9.height + 1, r9) !== col[0]) r9++;
    const cb = { chainId: net.chainId, height: t9.height + 1, prevHash: t9.hash, proposer: col[0], round: r9, time: new Date().toISOString(), records: [mal.records[0]] };
    cb.merkleRoot = await LG.merkleRoot([cb.records[0].id]); cb.hash = await LG.blockHash(cb);
    cb.endorsements = await Promise.all(col.map(async (n) => ({ node: n, sig: await PV.sign(await PV.importPriv(net.nodeKeys[n].privJwk), LG.endorsePart(cb.chainId, cb.height, cb.hash)) })));
    const hr = await req("POST", net.url(hon) + "/final", { block: cb });
    out.twoColluding = { colluders: col, honestNode: hon, honestRefused: !!(hr && !hr.ok), reason: hr && hr.reason, note: "the colluding pair can endorse a block (not prevented); the honest node refuses it, so the copies diverge visibly" };
  } finally { net.stop(); }
  R.e5 = out; log("  E5:", JSON.stringify({ healthy: out.healthy.median, down: out.oneNodeDown.median, eq: out.equivocation, col: out.twoColluding.honestRefused })); save();
}

/* ================= E6 performance ================= */
async function e6() {
  log("E6 performance...");
  const P = {}, env = { cpu: os.cpus()[0].model, cores: os.cpus().length, node: process.version, platform: os.platform() + " " + os.release(), ramGB: +(os.totalmem() / 2 ** 30).toFixed(1) };
  const time = async (fn, n) => { const a = []; for (let i = 0; i < n; i++) { const t = now(); await fn(i); a.push(now() - t); } return describe(a); };
  const png = fs.readFileSync(path.join(ROOT, "data/imaging/demo/nih_00000001_000.png")), dcm = fs.readFileSync(path.join(ROOT, "tests/fixtures/ledger/cxr_u16.dcm"));
  P.fileHash = { png_bytes: png.length, png: await time(() => PV.sha256Hex(png), 30), dicom_bytes: dcm.length, dicom: await time(() => PV.sha256Hex(dcm), 30) };
  P.pixelCanonPlusHash = { pngDecode: await time(() => pngRead(png), 10), png: await time(async () => { const im = pngRead(png); await PV.sha256Hex(PV.pixelsFromRGBA(im.rgba, im.w, im.h)); }, 10), dicom: await time(() => PV.sha256Hex(PV.pixelsFromDicom(new Uint8Array(dcm), dicomParser)), 30) };
  const kp = await PV.newKeyPair(), obj = { a: "x".repeat(200), n: 1 }; let sig;
  P.ecdsaSign = await time(async () => { sig = await PV.sign(kp.priv, obj); }, 500);
  P.ecdsaVerify = await time(() => PV.verify(kp.pub, obj, sig), 500);
  P.merkle = {};
  for (const m of [10, 100, 1000]) {
    const ids = Array.from({ length: m }, (_, i) => H("r" + i)), root = await LG.merkleRoot(ids), proof = await LG.merkleProof(ids, ri(m));
    P.merkle[m] = { root: await time(() => LG.merkleRoot(ids), 5), proofLength: proof.length, verify: await time(() => LG.verifyProof(ids[0], proof, root), 100) };
  }
  // ledger growth in one process: 100-record blocks of ACCESS records, then full verification at sizes
  const net = await LG.LocalNetwork.create(), blockMs = [], checkpoints = {};
  const target = 100000, sizes = [1000, 5000, 10000, 20000, 50000, 100000];
  let count = 0;
  while (count < target) {
    const recs = []; for (let i = 0; i < 100; i++) recs.push(await net.record("ACCESS", ["HA", "HB"][i % 2], { studyToken: "st_load", purpose: "care", scope: "image", requestNonce: PV.newSalt() }));
    const t = now(), r = await net.submit(recs); blockMs.push(now() - t); count += r.block.records.length;
    if (sizes.includes(count)) {
      const blocks = net.nodes.nA.blocks, bytes = Buffer.byteLength(JSON.stringify(blocks));
      const tv = now(), v = await LG.verifyChain(blocks, net.genesis.hash);
      checkpoints[count] = { blocks: blocks.length - 1, ledgerBytes: bytes, bytesPerRecord: Math.round(bytes / count), fullVerifyMs: +(now() - tv).toFixed(0), verified: v.ok };
      log("   ", count, JSON.stringify(checkpoints[count]));
    }
  }
  P.inProcessBlocksOf100 = { perBlockMs: describe(blockMs), perRecordMs: +(sum(blockMs) / count).toFixed(3), checkpoints, note: "3 nodes in one process: every node checks every record (3 x signature checks + rules)" };
  // receipt
  const b = net.nodes.nA.tip(), rc = await LG.receipt(b, b.records[50].id);
  P.receipt = { bytes: Buffer.byteLength(JSON.stringify(rc)), check: await time(() => LG.checkReceipt(rc, net.nodePubs()), 100) };
  // one study's footprint on the ledger
  const arts = await artefactHashes(JSON.parse(fs.readFileSync(path.join(ROOT, "data/imaging/versions.json"), "utf8")));
  const n2 = await LG.LocalNetwork.create({ artefacts: arts.list }), L = new Lifecycle(n2), rad = await L.newRadiologist("HA", "rad_x"), tok = PV.newToken();
  const steps = [];
  const tS = now();
  steps.push(await L.consent("HA", tok, { purpose: "care", recipients: ["HA"] }));
  steps.push(await L.access("HA", tok, "care", "image"));
  steps.push(await L.anchorImage("HA", tok, { fileBytes: dcm, pixelBytes: PV.pixelsFromDicom(new Uint8Array(dcm), dicomParser), uids: PV.dicomUIDs(new Uint8Array(dcm), dicomParser) }));
  steps.push(await L.anchorAnalysis("HA", tok, steps[2].id, { decision: "drafted" }, arts.byKind));
  steps.push(await L.anchorReport("HA", tok, steps[2].id, steps[3].id, "FINDINGS: x\nIMPRESSION: y", { resourceType: "DiagnosticReport" }, rad.certId));
  const lifeMs = now() - tS;
  P.perStudy = { records: steps.length, ledgerBytes: sum(steps.map((s) => Buffer.byteLength(JSON.stringify(L.find(s.id).record)))), lifecycleMsInProcess: +lifeMs.toFixed(1) };
  // the 3-process network: latency and throughput
  const n3 = await startNetwork("e6");
  try {
    P.network = { latencySingleRecord: describe(await latencyRun(n3, 150, ["nA", "nB", "nC"])) };
    const thr = [];
    for (const k of [500, 1000, 2000]) {
      const recs = []; for (let i = 0; i < k; i++) recs.push(await accessRec(n3));
      const t = now();
      for (let i = 0; i < k; i += 50) await req("POST", n3.url(["nA", "nB", "nC"][(i / 50) % 3]) + "/submit", { records: recs.slice(i, i + 50) });
      const s0 = await waitIncluded(n3, [recs[k - 1].id], ["nA", "nB", "nC"], 120000);
      let done = s0; for (const r of recs.filter((_, j) => j % 97 === 0)) done = done && await waitIncluded(n3, [r.id], ["nA", "nB", "nC"], 60000);
      const ms = now() - t; thr.push({ records: k, ms: +ms.toFixed(0), recordsPerSecond: +(k / (ms / 1000)).toFixed(1), allIncluded: done });
      log("   throughput", JSON.stringify(thr[thr.length - 1]));
    }
    P.network.throughput = thr;
    const s = await status(n3, "nA"); P.network.blocks = s.height;
  } finally { n3.stop(); }
  R.e6 = { environment: env, results: P }; save();
}

/* ================= E7 privacy ================= */
async function e7() {
  log("E7 privacy...");
  const arts = await artefactHashes(JSON.parse(fs.readFileSync(path.join(ROOT, "data/imaging/versions.json"), "utf8")));
  const net = await LG.LocalNetwork.create({ artefacts: arts.list }), L = new Lifecycle(net);
  const png = fs.readFileSync(path.join(ROOT, "data/imaging/demo/nih_00000001_000.png")), im = pngRead(png), px = PV.pixelsFromRGBA(im.rgba, im.w, im.h);
  const fileD = H(png), pxD = H(Buffer.from(px));
  const commits = new Set(); let collisions = 0, plainDigestOnChain = 0;
  const pairs = 50; const ids = [];
  for (let i = 0; i < pairs * 2; i++) {
    const t = PV.newToken(); await L.consent("HA", t, { purpose: "care", recipients: ["HA"] });
    const r = await L.anchorImage("HA", t, { fileBytes: png, pixelBytes: px }); ids.push([t, r.id]);
    const b = L.find(r.id).record.body; for (const c of [b.fileCommit, b.pixelCommit]) { if (commits.has(c)) collisions++; commits.add(c); }
  }
  const chainText = JSON.stringify(net.nodes.nA.blocks);
  if (chainText.includes(fileD) || chainText.includes(pxD)) plainDigestOnChain++;
  // which fields are in clear on the ledger
  const fields = {};
  net.nodes.nA.blocks.slice(1).forEach((b) => b.records.forEach((r) => { Object.keys(r.body).forEach((k) => { const key = r.type + "." + k; fields[key] = (fields[key] || 0) + 1; }); }));
  // erasure
  const [t0, id0] = ids[0]; await L.erase("HA", t0);
  const after = await L.verifyItem(id0, "file", fileD), other = await L.verifyItem(ids[1][1], "file", fileD);
  const v = await LG.verifyChain(net.nodes.nB.blocks, net.genesis.hash);
  const tokenRecords = net.nodes.nA.blocks.flatMap((b) => b.records).filter((r) => JSON.stringify(r.body).includes(t0)).map((r) => r.type);
  R.e7 = { sameImageInDifferentStudies: { studies: pairs * 2, distinctCommitments: commits.size, collisions, unsaltedDigestFoundOnLedger: plainDigestOnChain > 0 },
    fieldsInClear: fields,
    erasure: { erasedStudyStillVerifiable: after.ok, reason: after.reason, otherStudyUnaffected: other.ok, chainStillVerifies: v.ok, whatRemainsForErasedToken: tokenRecords },
    residualRisks: ["records of one study share its pseudonymous token, so their number, types and times are visible", "organisation names, purposes, recipients and record times are in clear", "artefact hashes are public by design", "a receipt (salt) handed out before erasure still works for whoever holds it"] };
  log("  E7:", JSON.stringify(R.e7.sameImageInDifferentStudies), JSON.stringify(R.e7.erasure)); save();
}

/* ================= E8 baselines ================= */
async function e8() {
  log("E8 baselines...");
  const orgA = await PV.newKeyPair();
  // B1: central append-only log (a database table the operator controls)
  const B1 = { name: "Central append-only log", make: () => ({ rows: [] }), add: async (s, r) => { s.rows.push(Object.assign({ seq: s.rows.length + 1 }, r)); }, verify: async (s) => ({ ok: s.rows.every((r, i) => r.seq === i + 1) }) };
  // B2: single-organisation hash chain (RadSentinel v2.0 audit trail, R4)
  const B2 = { name: "Single-organisation hash chain (v2.0 R4)", make: () => ({ c: new RA.AuditChain() }), add: async (s, r) => { s.c.add("HA", r.type, JSON.stringify(r.body), r.time); }, verify: async (s) => s.c.verify(), recompute: (s) => { const c = new RA.AuditChain(); s.c.entries.forEach((e) => c.add(e.actor, e.action, e.detail, e.time)); s.c = c; } };
  // B3: signed manifest: each record signed by the organisation, no chain
  const B3 = { name: "Signed manifest (no chain)", make: () => ({ rows: [] }), add: async (s, r) => { const x = { seq: s.rows.length + 1, time: r.time, type: r.type, body: r.body }; x.sig = await PV.sign(orgA.priv, x.seq ? { seq: x.seq, time: x.time, type: x.type, body: x.body } : x); s.rows.push(x); },
    verify: async (s) => { for (const x of s.rows) if (!(await PV.verify(orgA.pub, { seq: x.seq, time: x.time, type: x.type, body: x.body }, x.sig))) return { ok: false }; return { ok: s.rows.every((x, i) => x.seq === i + 1) }; },
    resign: async (s) => { for (let i = 0; i < s.rows.length; i++) { const x = s.rows[i]; x.seq = i + 1; x.sig = await PV.sign(orgA.priv, { seq: x.seq, time: x.time, type: x.type, body: x.body }); } } };
  // B2a: the same hash chain, but its latest fingerprint is sent to an outside party every 10 entries (anchoring)
  const B2a = { name: "Hash chain with fingerprint sent out every 10 entries", make: () => ({ c: new RA.AuditChain(), anchors: [] }), add: async (s, r) => { const e = s.c.add("HA", r.type, JSON.stringify(r.body), r.time); if (e.seq % 10 === 0) s.anchors.push([e.seq, e.hash]); },
    verify: async (s) => { const v = s.c.verify(); return { ok: v.ok && s.anchors.every(([q, h]) => s.c.entries[q - 1] && s.c.entries[q - 1].hash === h) }; }, recompute: B2.recompute };
  const sample = () => Array.from({ length: 50 }, (_, i) => ({ type: "REPORT", time: new Date(Date.UTC(2026, 11, 1) + i * 6e4).toISOString(), body: { report: "r" + i, commit: H("c" + i) } }));
  const attacks = ["outsider edits a stored record", "operator edits a record and recomputes", "operator deletes a record and recomputes", "operator back-dates a fabricated record", "operator rewrites the whole history", "one organisation alone rewrites (others hold copies)", "two of three organisations collude"];
  const matrix = {};
  for (const B of [B1, B2, B2a, B3]) {
    const row = {};
    for (const a of attacks) {
      const s = B.make(); for (const r of sample()) await B.add(s, r);
      const rows = s.rows || s.c.entries;
      if (a.startsWith("outsider")) { if (s.rows) s.rows[10].body = { report: "forged" }; else s.c.entries[10].detail = "forged"; }
      else if (/edits a record/.test(a)) { if (s.rows) { s.rows[10].body = { report: "forged" }; if (B.resign) await B.resign(s); } else { s.c.entries[10].detail = "forged"; B.recompute(s); } }
      else if (/deletes/.test(a)) { if (s.rows) { s.rows.splice(10, 1); s.rows.forEach((x, i) => { x.seq = i + 1; }); if (B.resign) await B.resign(s); } else { s.c.entries.splice(10, 1); B.recompute(s); } }
      else if (/back-dates/.test(a)) { const f = { type: "REPORT", time: "2026-12-01T00:05:30.000Z", body: { report: "fabricated" } }; if (s.rows) { s.rows.splice(6, 0, Object.assign({}, f)); s.rows.forEach((x, i) => { x.seq = i + 1; }); if (B.resign) await B.resign(s); } else { s.c.entries.splice(6, 0, { seq: 0, time: f.time, actor: "HA", action: f.type, detail: JSON.stringify(f.body), prev: "" }); B.recompute(s); } }
      else { if (s.rows) { s.rows.forEach((x) => { x.body = { report: "rewritten" }; }); if (B.resign) await B.resign(s); } else { s.c.entries.forEach((e) => { e.detail = "rewritten"; }); B.recompute(s); } }
      if (B === B2a && /alone rewrites/.test(a)) { row[a] = row["operator rewrites the whole history"]; continue; }
      if (B === B2a && /collude/.test(a)) { row[a] = "not applicable (one organisation plus a fingerprint keeper)"; continue; }
      row[a] = /alone rewrites|collude/.test(a) ? "not detected (no other copy exists)" : (await B.verify(s)).ok ? "not detected" : "detected";
    }
    matrix[B.name] = row;
  }
  // B4: the 3-node ledger, attacks done for real against node copies; the verifier is the auditor's own node
  const net = await LG.LocalNetwork.create(); const recs = [];
  for (const r of sample()) { const x = await net.record("ACCESS", "HA", { studyToken: "st_" + r.body.report, purpose: "care", scope: "image", requestNonce: PV.newSalt() }); recs.push(x); await net.submit([x]); }
  const auditorView = async (forged, colluders) => {
    // the auditor (nC) receives the operator's version and checks it against its own copy and the endorsement rules
    const v = await LG.verifyChain(forged, net.genesis.hash);
    const differs = forged.length !== net.nodes.nC.blocks.length || forged.some((b, i) => !net.nodes.nC.blocks[i] || net.nodes.nC.blocks[i].hash !== b.hash);
    return !v.ok || differs;
  };
  const row4 = {}, cl = () => JSON.parse(JSON.stringify(net.nodes.nA.blocks));
  // the operator of Hospital A holds Hospital A's organisation key and node nA's key, so forged records are properly
  // signed by Hospital A; only the other organisations' node keys are out of its reach
  const forge = (tok) => net.record("ACCESS", "HA", { studyToken: tok, purpose: "care", scope: "image", requestNonce: PV.newSalt() });
  const reEndorse = async (blocks, from, nodes) => { for (let i = from; i < blocks.length; i++) { const b = blocks[i]; b.height = i; b.prevHash = blocks[i - 1].hash; b.merkleRoot = await LG.merkleRoot(b.records.map((r) => r.id)); b.hash = await LG.blockHash(b); b.endorsements = []; for (const n of nodes) b.endorsements.push({ node: n, sig: await PV.sign(net.nodeKeys[n].priv, LG.endorsePart(b.chainId, b.height, b.hash)) }); } };
  const judge = async (f) => { const v = await LG.verifyChain(f, net.genesis.hash); if (!v.ok) return "detected: fails the endorsement and rule checks (" + v.reason.split(":")[0] + ")"; return (await auditorView(f)) ? "not prevented; detected only because the honest node's own copy differs" : "not detected"; };
  { const f = cl(); f[11].records[0].body.studyToken = "st_forged"; row4[attacks[0]] = await judge(f); }
  { const f = cl(); f[11].records[0] = await forge("st_forged"); await reEndorse(f, 11, ["nA"]); row4[attacks[1]] = await judge(f); }
  { const f = cl(); f.splice(11, 1); await reEndorse(f, 11, ["nA"]); row4[attacks[2]] = await judge(f); }
  { const f = cl(); f[7].records.push(await forge("st_fab")); await reEndorse(f, 7, ["nA"]); row4[attacks[3]] = await judge(f); }
  { const f = cl(); for (const b of f.slice(1)) for (let j = 0; j < b.records.length; j++) b.records[j] = await forge("st_rw"); await reEndorse(f, 1, ["nA"]); row4[attacks[4]] = await judge(f); }
  row4[attacks[5]] = row4[attacks[1]];
  { const f = cl(); f[11].records[0] = await forge("st_forged"); await reEndorse(f, 11, ["nA", "nB"]); row4[attacks[6]] = await judge(f); }
  matrix["Permissioned ledger, 3 nodes (v3.0)"] = row4;
  // costs per record, measured
  const cost = {};
  for (const B of [B1, B2, B2a, B3]) { const s = B.make(), t = now(), rs = Array.from({ length: 500 }, (_, i) => ({ type: "ACCESS", time: new Date().toISOString(), body: { i, commit: H("x" + i) } })); for (const r of rs) await B.add(s, r); const ms = now() - t; cost[B.name] = { msPerRecord: +(ms / 500).toFixed(4), bytesPerRecord: Math.round(Buffer.byteLength(JSON.stringify(s.rows || s.c.entries)) / 500) }; }
  { const n = await LG.LocalNetwork.create(), t = now(); let c = 0; for (let k = 0; k < 5; k++) { const rs = []; for (let i = 0; i < 100; i++) rs.push(await n.record("ACCESS", "HA", { studyToken: "st_x", purpose: "care", scope: "image", requestNonce: PV.newSalt() })); await n.submit(rs); c += 100; } const ms = now() - t; cost["Permissioned ledger, 3 nodes (v3.0)"] = { msPerRecord: +(ms / c).toFixed(4), bytesPerRecord: Math.round(Buffer.byteLength(JSON.stringify(n.nodes.nA.blocks)) / c), note: "in one process; the 3-process network figures are in E6" }; }
  R.e8 = { attacks, detection: matrix, cost, keys: { "Central append-only log": "none", "Single-organisation hash chain (v2.0 R4)": "none", "Hash chain with fingerprint sent out every 10 entries": "none (needs an outside party to keep the fingerprints)", "Signed manifest (no chain)": "1 per organisation", "Permissioned ledger, 3 nodes (v3.0)": "2 per organisation (organisation + node) and 1 per radiologist" }, partiesOnline: { "Permissioned ledger, 3 nodes (v3.0)": "2 of 3 nodes to add records; any 1 to read and verify" } };
  log("  E8:", JSON.stringify(matrix)); save();
}

(async () => {
  R.generated = new Date().toISOString(); R.version = JSON.parse(fs.readFileSync(path.join(ROOT, "data/imaging/versions.json"), "utf8")).app + " ledger experiments v1";
  const steps = { e1, e2, e3, e4, e5, e6, e7, e8 };
  for (const k of only) { const t = now(); await steps[k](); R[k] = R[k] || {}; R[k].runSeconds = +((now() - t) / 1000).toFixed(1); save(); }
  log("written", OUTF);
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
