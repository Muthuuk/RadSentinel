/* ledger_app.js - tile B "Provenance ledger" (RadSentinel v3.0) and the hooks that tile I calls.
 *
 * In this browser the three organisations (Hospital A, Hospital B, an independent auditor) are SIMULATED: their nodes
 * run in this tab with keys made here. That shows the rules, signatures, Merkle proofs, consent checks and tamper
 * detection, but it is not a distributed system. The separate-process network and the measured results are in
 * tools/ledger_node.js and tools/ledger_experiments.js (data/ledger/experiment_results.json).
 *
 * Only salted fingerprints and pseudonymous tokens are written to the ledger. Salts stay in this tab's vault.
 *   hooks: onAnalysed(caseObj, fileBytes)  records consent (demo), an access check, IMAGE and ANALYSIS
 *          onSigned(caseObj, signed, fhir)  records the radiologist-signed REPORT (a new version if signed again)
 */
(function (global) {
  "use strict";
  const { h, $, esc } = global.Core;
  const PV = global.RadProvenance, LG = global.RadLedger, CT = global.RadContracts, LC = global.RadLifecycle;
  let ctx = null;
  const pill = (c, t) => `<span class="pill ${c}">${esc(t)}</span>`;
  const short = (x) => (x ? String(x).slice(0, 10) + "..." : "-");
  const ORGNAME = { HA: "Hospital A (radiology)", HB: "Hospital B (referrer)", AU: "Independent auditor" };

  function S() { const s = ctx.state; if (!s.ledger) s.ledger = { net: null, L: null, starting: null, cases: [], certs: {}, auto: true, last: null }; return s.ledger; }
  const log = (a, d, who) => ctx.log(a, d, who);

  async function ensure() {
    const st = S(); if (st.net) return st;
    if (!st.starting) st.starting = (async () => {
      let arts = { list: [], byKind: {} };
      try { arts = await LC.artefactHashes(await (await fetch("data/imaging/versions.json")).json()); } catch (e) { /* the ledger still works; analyses will be refused as unapproved */ }
      st.net = await LG.LocalNetwork.create({ chainId: "radsentinel-browser-demo-1", artefacts: arts.list });
      st.L = new LC.Lifecycle(st.net); st.arts = arts;
      log("Provenance ledger started (tile B)", `3 simulated nodes in this browser; genesis ${st.net.genesis.hash.slice(0, 16)}...; ${arts.list.length} approved artefact versions`);
      global.Core.trace("Act", "Provenance ledger started: two hospitals and an auditor (simulated in this browser), 2 of 3 must endorse each block.", "check");
      return st;
    })();
    return st.starting;
  }
  const caseOf = (c) => S().cases.find((x) => x.c === c);

  /* ---------- hooks used by tile I ---------- */
  async function onAnalysed(c, fileBytes) {
    const st = await ensure(), L = st.L;
    if (c.isPrior || !c.canonPx) return null;
    const token = PV.newToken(), k = { c, token, name: c.name, consentId: null, imageId: null, analysisId: null, reports: [], notes: [] };
    st.cases.push(k); st.last = k;
    if (st.auto) { const g = await L.consent("HA", token, { purpose: "care", recipients: ["HA"], formText: "demo consent for a made-up patient" }); k.consentId = g.consentId; k.notes.push(`demo consent for care recorded (block ${g.block ? g.block.height : "-"})`); }
    const acc = await L.access("HA", token, "care", "image");
    k.notes.push(`access check for care: ${acc.outcome}`);
    if (acc.outcome !== "granted") return k;
    let uids = null; try { if (c.dicom) uids = PV.dicomUIDs(fileBytes); } catch (e) { uids = null; }
    const im = await L.anchorImage("HA", token, { fileBytes, pixelBytes: c.canonPx, uids, modality: c.dicom ? c.dicom.modality || "DX" : "CR", view: c.view || "frontal" });
    if (!im.ok) { k.notes.push("image not recorded: " + im.reason); return k; }
    k.imageId = im.id; k.imageBlock = im.block.height;
    const decision = c.refused ? "refused" : c.decision && c.decision.abstain ? "abstained" : "drafted";
    const result = { decision, reasons: c.refused ? c.quality.filter((q) => q.status === "fail").map((q) => q.id) : c.decision ? c.decision.reasons : [],
      findings: (c.findings || []).map((f) => ({ label: f.label, p: f.p.toFixed(4), band: f.band })), novelty: c.novelty ? c.novelty.score.toFixed(4) : null, patterns: c.pattern ? c.pattern.patterns.map((x) => x.id) : [] };
    k.result = result;
    const an = await L.anchorAnalysis("HA", token, im.id, result, st.arts.byKind);
    if (an.ok) { k.analysisId = an.id; k.analysisBlock = an.block.height; } else k.notes.push("analysis not recorded: " + an.reason);
    log("Anchored on the provenance ledger", `study ${token.slice(0, 11)}...: IMAGE block ${k.imageBlock}${k.analysisId ? `, ANALYSIS (${decision}) block ${k.analysisBlock}` : ""}`);
    return k;
  }
  async function certFor(name) {
    const st = await ensure(), key = name.trim().toLowerCase();
    if (st.certs[key]) return st.certs[key];
    const pseud = "rad_" + (await PV.sha256Hex("rs-pseudonym:" + key)).slice(0, 12);
    const r = await st.L.newRadiologist("HA", pseud);
    st.certs[key] = { certId: r.certId, pseud }; return st.certs[key];
  }
  async function onSigned(c, s, fhir) {
    const st = await ensure(), k = caseOf(c);
    if (!k || !k.imageId || s.reject) return null;
    const cert = await certFor(s.name), prev = k.reports[k.reports.length - 1];
    const r = await st.L.anchorReport("HA", k.token, k.imageId, k.analysisId, s.text, fhir, cert.certId, prev ? { version: prev.version + 1, supersedes: prev.id } : {});
    if (!r.ok) return { ok: false, reason: r.reason };
    k.reports.push({ id: r.id, version: prev ? prev.version + 1 : 1, block: r.block.height, signer: cert.pseud, text: s.text, fhir });
    log("Signed report anchored on the provenance ledger", `version ${prev ? prev.version + 1 : 1}, block ${r.block.height}; signer certificate ${cert.certId} (${cert.pseud})`);
    return { ok: true, version: prev ? prev.version + 1 : 1, block: r.block.height, endorsers: r.block.endorsements.map((e) => e.node), pseud: cert.pseud };
  }
  /** Small summary card for tile I. */
  function caseCard(k) {
    if (!k) return null;
    const ok = !!k.imageId;
    return h("div", { class: "card", html: `<h3>Provenance ledger</h3><div class="result ${ok ? "green" : "red"}"><p>${ok ? pill("green", "Recorded") : pill("red", "Not recorded")} Study token <code>${esc(k.token.slice(0, 14))}...</code> (pseudonymous). ${ok ? `Image fingerprints at block ${k.imageBlock}${k.analysisId ? `, AI result and the five artefact versions at block ${k.analysisBlock} (decision: <b>${esc(k.result.decision)}</b>)` : ""}.` : ""}</p><p class="hint">${k.notes.map(esc).join("; ")}. Only salted fingerprints are on the ledger. Open tile B to verify, withdraw consent or erase.</p></div>` });
  }

  /* ---------- tile B ---------- */
  async function renderLedger(p) {
    const st = S();
    p.append(h("p", { class: "hint", html: "A <b>permissioned ledger</b> is a shared record kept by a fixed set of known organisations. Here they are Hospital A (radiology), Hospital B (the referrer) and an independent auditor. Every block of records needs the signatures (endorsements) of <b>2 of the 3</b>, and every node checks every record against the rules first: consent, approved model versions, a valid radiologist certificate. Only <b>salted fingerprints</b> (SHA-256 mixed with a secret) and pseudonymous tokens go on the ledger, never images, report text or names. <b>In this browser the three organisations are simulated</b> in one tab, to show how it works; it is not a distributed system. The separate-process test network and the measured results are described in the user guide." }));
    const out = h("div", { id: "lg_out" }); p.append(out);
    out.innerHTML = `<div class="result amber">Starting the ledger (making keys for three organisations)...</div>`;
    await ensure(); draw();
  }
  function draw() {
    const st = S(), out = $("#lg_out"); if (!out) return;
    out.innerHTML = "";
    const net = st.net, ref = net.anyLive() || net.nodes.nA;
    // nodes
    const nodes = h("div", { class: "card" }, h("h3", {}, "B1. The three nodes"),
      h("div", { class: "grid3", style: "display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px" }, ...Object.values(net.nodes).map((n) => h("div", { class: "result " + (n.behaviour.offline ? "red" : "green"), html: `<p><b>${esc(n.id)}</b>: ${esc(ORGNAME[n.org])}</p><p>${n.behaviour.offline ? pill("red", "Offline") : pill("green", "Online")} height ${n.tip().height}, last block <code>${esc(short(n.tip().hash))}</code></p>${n.alarms.length ? `<p>${pill("red", "Fork alarm")}</p>` : ""}` },
        h("button", { class: "btn3d small light", type: "button", onclick: () => { n.behaviour.offline = !n.behaviour.offline; if (!n.behaviour.offline) catchUp(n); log("Ledger node " + (n.behaviour.offline ? "taken offline" : "back online"), n.id); draw(); } }, n.behaviour.offline ? "Bring online" : "Take offline")))),
      h("p", { class: "hint" }, "Take one node offline and analyse an image: blocks are still final with 2 of 3. Take two offline: nothing can be recorded, and tile I says so. A node that comes back copies the blocks it missed and checks every one."));
    out.append(nodes);
    // current study
    const k = st.last;
    const sc = h("div", { class: "card" }, h("h3", {}, "B2. Consent and access for the current study"));
    if (!k) sc.append(h("p", {}, "Analyse an image in tile I first. Each analysed image becomes a study with its own pseudonymous token."));
    else {
      const cons = (ref.state.get("consentsByStudy", k.token) || []).map((id) => [id, ref.state.get("consents", id)]);
      const erased = (ref.state.get("studies", k.token) || {}).erased;
      sc.append(h("div", { html: `<p>Study <code>${esc(k.token)}</code> (${esc(k.name)})${erased ? " " + pill("red", "Erased") : ""}</p><table class="tbl"><tr><th>Consent</th><th>Purpose</th><th>Recipients</th><th>Scope</th><th>Expiry</th><th>Status</th></tr>${cons.map(([id, c]) => `<tr><td><code>${esc(id.slice(0, 14))}</code></td><td>${esc(c.purpose)}</td><td>${esc(c.recipients.join(", "))}</td><td>${esc(c.scope.join(", "))}</td><td>${esc(c.expiry ? c.expiry.slice(0, 10) : "none")}</td><td>${c.revoked ? pill("red", "Withdrawn") : pill("green", "Active")}</td></tr>`).join("") || "<tr><td colspan=6>none</td></tr>"}</table><p class="hint">Withdrawal works forwards only: later access and new work are refused (and the refusal is recorded); what was already done stays on the ledger and stays checkable. A consent record shows what was recorded, not that the consent was informed or legally valid.</p>` }));
      const purpose = h("select", { id: "lg_purpose" }, ...["care", "research", "teaching"].map((x) => h("option", { value: x }, x)));
      const org = h("select", { id: "lg_org" }, ...Object.entries(ORGNAME).map(([o, n]) => h("option", { value: o }, n)));
      const scope = h("select", { id: "lg_scope" }, ...["image", "analysis", "report"].map((x) => h("option", { value: x }, x)));
      const msg = h("div", { id: "lg_msg" });
      sc.append(h("div", { class: "row" }, h("label", {}, "Purpose ", purpose), h("label", {}, "Organisation ", org), h("label", {}, "Scope ", scope)),
        h("div", { class: "row" },
          h("button", { class: "btn3d small", type: "button", onclick: () => act(async () => { const r = await st.L.consent("HA", k.token, { purpose: $("#lg_purpose").value, recipients: [$("#lg_org").value], scope: ["image", "analysis", "report"] }); return r.ok ? `Consent for ${$("#lg_purpose").value} by ${$("#lg_org").value} recorded at block ${r.block.height}.` : "Refused: " + r.reason; }) }, "Record consent"),
          h("button", { class: "btn3d small light", type: "button", onclick: () => act(async () => { const r = await st.L.access($("#lg_org").value, k.token, $("#lg_purpose").value, $("#lg_scope").value); return r.ok ? `Access request recorded at block ${r.block.height}: <b>${esc(r.outcome)}</b>.` : "Refused: " + r.reason; }) }, "Request access"),
          h("button", { class: "btn3d small light", type: "button", onclick: () => act(async () => { const live = cons.filter(([, c]) => !c.revoked); if (!live.length) return "No active consent to withdraw."; const out2 = []; for (const [id] of live) { const r = await st.L.revoke("HA", id); out2.push(r.ok ? `withdrawn at block ${r.block.height}` : r.reason); } log("Consent withdrawn (tile B)", k.token.slice(0, 11) + "..."); return "Consent " + out2.join("; ") + ". Try signing the report in tile I now: it will be refused."; }) }, "Withdraw consent"),
          h("button", { class: "btn3d small red", type: "button", onclick: () => act(async () => { const r = await st.L.erase("HA", k.token); log("Study erased (tile B)", k.token.slice(0, 11) + "..."); return r.ok ? `Erasure recorded at block ${r.block.height} and the study's key destroyed in the vault. Its fingerprints can no longer be checked by anyone; the chain itself still verifies.` : "Refused: " + r.reason; }) }, "Erase this study")), msg);
    }
    out.append(sc);
    // verify
    const vf = h("input", { type: "file", id: "lg_file" }), vt = h("textarea", { id: "lg_text", rows: 4, placeholder: "Paste the signed report text here to check it" });
    out.append(h("div", { class: "card" }, h("h3", {}, "B3. Verify an image or a report"),
      h("p", { class: "hint" }, "Choose an image (PNG, JPEG or DICOM) or a saved FHIR report (.json), or paste report text. RadSentinel recomputes the fingerprint, mixes in the salt from this tab's vault and compares it with every matching ledger record, then checks the Merkle proof and the 2-of-3 endorsements. A match proves the item is unchanged since it was recorded; it does not prove the image belongs to the right patient or that the AI was right."),
      h("div", { class: "row" }, vf, h("button", { class: "btn3d small", type: "button", onclick: verifyFile }, "Verify file")),
      vt, h("div", { class: "row" }, h("button", { class: "btn3d small", type: "button", onclick: verifyText }, "Verify report text")), h("div", { id: "lg_vout" })));
    // blocks
    const blocks = ref.blocks.slice(-12).reverse();
    out.append(h("div", { class: "card" }, h("h3", {}, `B4. The ledger (${ref.blocks.length - 1} blocks)`),
      h("div", { style: "overflow-x:auto", html: `<table class="tbl"><tr><th>Block</th><th>Time (asserted)</th><th>Leader</th><th>Endorsed by</th><th>Records</th><th>Fingerprint</th></tr>${blocks.map((b) => `<tr><td>${b.height}</td><td>${esc(b.time.slice(11, 19))}</td><td>${esc(b.proposer)}</td><td>${esc(b.endorsements.map((e) => e.node).join(", ") || "-")}</td><td>${esc(b.records.map((r) => r.type).join(", "))}</td><td><code>${esc(short(b.hash))}</code></td></tr>`).join("")}</table>` }),
      h("div", { class: "row" },
        h("button", { class: "btn3d small", type: "button", onclick: async () => { const v = await LG.verifyChain(ref.blocks, net.genesis.hash); $("#lg_cout").innerHTML = v.ok ? `<div class="result green">${pill("green", "Verified")} All ${v.height} blocks checked from the pinned genesis block: links, Merkle roots, 2-of-3 endorsements with the keys in force at each height, and every rule replayed in order.</div>` : `<div class="result red">${pill("red", "Failed")} ${esc(v.reason)}</div>`; log("Ledger verified in full", v.ok ? `${v.height} blocks` : v.reason); } }, "Verify the whole chain"),
        h("button", { class: "btn3d small light", type: "button", onclick: tamperDemo }, "Show what tampering looks like"),
        h("button", { class: "btn3d small light", type: "button", onclick: () => { const blob = new Blob([JSON.stringify({ app: "RadSentinel", note: "simulated browser ledger: fingerprints and pseudonymous tokens only", genesisHash: net.genesis.hash, blocks: ref.blocks }, null, 1)], { type: "application/json" }); const x = h("a", { href: URL.createObjectURL(blob), download: "RadSentinel_ledger.json" }); document.body.append(x); x.click(); x.remove(); log("Ledger exported", `${ref.blocks.length - 1} blocks`); } }, "Download the ledger")),
      h("div", { id: "lg_cout" })));
    out.append(h("div", { class: "card", html: `<h3>B5. What the ledger adds, and what it does not</h3><table class="tbl"><tr><th>Attack (measured in the experiments)</th><th>Central log</th><th>Hash chain (R4)</th><th>Signed manifest</th><th>3-node ledger</th></tr>
      <tr><td>Outsider edits a stored record</td><td>${pill("red", "missed")}</td><td>${pill("green", "found")}</td><td>${pill("green", "found")}</td><td>${pill("green", "found")}</td></tr>
      <tr><td>The operator edits, deletes or back-dates, then recomputes</td><td>${pill("red", "missed")}</td><td>${pill("red", "missed")}</td><td>${pill("red", "missed")}</td><td>${pill("green", "found")}</td></tr>
      <tr><td>Two of the three organisations collude</td><td colspan=3>not applicable (one organisation)</td><td>${pill("amber", "not prevented")} visible only in the honest node's copy</td></tr></table>
      <p class="hint">A hash chain whose latest fingerprint is regularly sent to an outside party also catches the operator's edits; the ledger generalises that idea to several organisations that each check the rules. The costs are keys to manage, two organisations online to add records, and about 20-25 ms per record on the test network.</p>` }));
  }
  async function catchUp(n) { const ref = Object.values(S().net.nodes).find((x) => x !== n && !x.behaviour.offline); if (!ref) return; for (const b of ref.blocks.slice(n.blocks.length)) await n.accept(b); }
  async function act(fn) { const m = $("#lg_msg"); if (m) m.innerHTML = `<div class="result amber">Working...</div>`; let t; try { t = await fn(); } catch (e) { t = "Error: " + e.message; } draw(); const m2 = $("#lg_msg"); if (m2) m2.innerHTML = `<div class="result ${/^Refused|^Error|^No /.test(t) ? "red" : "green"}">${t}</div>`; }

  async function check(recordId, field, digest) { return S().L.verifyItem(recordId, field, digest); }
  async function verifyFile() {
    const f = $("#lg_file").files[0], o = $("#lg_vout"); if (!f) { o.innerHTML = `<div class="result amber">Choose a file first.</div>`; return; }
    const st = S(), bytes = new Uint8Array(await f.arrayBuffer()), rows = [];
    if (/\.json$/i.test(f.name)) {
      let obj; try { obj = JSON.parse(new TextDecoder().decode(bytes)); } catch (e) { o.innerHTML = `<div class="result red">This is not valid JSON.</div>`; return; }
      const d = await PV.sha256Hex(PV.canon(obj));
      for (const k of st.cases) for (const r of k.reports) { const v = await check(r.id, "fhir", d); rows.push([k, `report v${r.version}`, v]); }
    } else {
      const fd = await PV.sha256Hex(bytes);
      for (const k of st.cases) if (k.imageId) { const v = await check(k.imageId, "file", fd); rows.push([k, "image file", v]); }
      try {
        const px = await global.RadImagingUI._canonPixels(bytes, f.name), pd = await PV.sha256Hex(px);
        for (const k of st.cases) if (k.imageId) { const v = await check(k.imageId, "pixel", pd); rows.push([k, "image pixels", v]); }
      } catch (e) { rows.push([null, "image pixels", { ok: false, reason: "could not read the pixels: " + e.message }]); }
    }
    o.innerHTML = report(rows);
  }
  async function verifyText() {
    const st = S(), t = $("#lg_text").value, o = $("#lg_vout"); if (!t.trim()) { o.innerHTML = `<div class="result amber">Paste a report first.</div>`; return; }
    const d = await PV.sha256Hex(PV.canonReportText(t)), rows = [];
    for (const k of st.cases) for (const r of k.reports) rows.push([k, `report text v${r.version}`, await check(r.id, "content", d)]);
    o.innerHTML = report(rows);
  }
  function report(rows) {
    if (!rows.length) return `<div class="result amber">Nothing on the ledger to compare with yet.</div>`;
    const hit = rows.filter(([, , v]) => v.ok);
    return `<div class="result ${hit.length ? "green" : "red"}"><p>${hit.length ? pill("green", "Match") + ` Unchanged since it was recorded: ${hit.map(([k, what, v]) => `${esc(what)} of study <code>${esc(k.token.slice(0, 11))}</code> (block ${v.height}, endorsed by ${esc(v.endorsers.join(", "))})`).join("; ")}.` : pill("red", "No match") + " This item does not match anything recorded (it has been changed, or was never recorded, or its study was erased)."}</p>${rows.filter(([, , v]) => v.erased).length ? `<p class="hint">Some studies were erased: their fingerprints can no longer be checked, by design.</p>` : ""}</div>`;
  }
  async function tamperDemo() {
    const st = S(), ref = st.net.anyLive(), copy = JSON.parse(JSON.stringify(ref.blocks)), o = $("#lg_cout");
    const i = copy.findIndex((b, j) => j > 0 && b.records.some((r) => r.type === "IMAGE" || r.type === "REPORT"));
    if (i < 0) { o.innerHTML = `<div class="result amber">Analyse an image in tile I first, so there is something to tamper with.</div>`; return; }
    const r = copy[i].records.find((x) => x.type === "IMAGE" || x.type === "REPORT"), field = r.type === "IMAGE" ? "pixelCommit" : "contentCommit";
    r.body[field] = r.body[field].replace(/^./, (ch) => (ch === "a" ? "b" : "a"));
    const v = await LG.verifyChain(copy, st.net.genesis.hash);
    o.innerHTML = `<div class="result red"><p>On a <b>copy</b> of the ledger, one character of the ${esc(r.type)} record's ${esc(field)} in block ${i} was changed. ${pill("red", "Detected")} ${esc(v.reason)}.</p><p class="hint">Changing the record changes its id, so its organisation signature, the block's Merkle root, the block fingerprint and the two endorsements no longer match. Re-making them needs the private keys of two of the three organisations. The real ledger was not changed.</p></div>`;
    log("Tamper demonstration (copy only)", `changed ${r.type} in block ${i}: ${v.reason}`);
  }

  const api = { bind: (c) => { ctx = c; }, renderLedger, onAnalysed, onSigned, caseCard, ensure, _state: () => S() };
  global.RadLedgerUI = api;
})(typeof window !== "undefined" ? window : globalThis);
