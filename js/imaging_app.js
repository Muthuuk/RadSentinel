/* imaging_app.js - the screens for RadSentinel v2.0's image stages and the R5 discrepancy log.
 *
 *   Tile I  "Image to draft report": I1 input and quality gate -> I2 pattern recognition and heat maps -> I3 pattern
 *           intelligence -> I4 novelty and safe abstention -> I5 similar cases and prior comparison -> I6 evidence-linked
 *           draft, critical-finding confirmation, sign-off (with the R1 check) and export (PDF, FHIR-shaped JSON)
 *   Tile R5 "Discrepancy log": every disagreement and edit, its seriousness and action; acceptance, edit and abstention
 *           rates (automation-bias watch)
 *
 * Everything runs in this browser tab. The audit trail records the image FILE's SHA-256 and the five artefact versions,
 * never the image or its pixels. v3.0: after analysis and at sign-off, tile I calls the provenance ledger (ledger_app.js),
 * which records only salted fingerprints. app.js calls RadImagingUI.bind(...) to share its state and audit log.
 */
(function (global) {
  "use strict";
  const { h, $, esc } = global.Core;
  const I = global.RadImagingInput, M = global.RadImagingModel, P = global.RadPatterns, R = global.RadRetrieval, W = global.RadReportWriter, RA = global.RadAgents;
  let ctx = null; // { state, log, pill, colabBtn }
  const DEMOS = [
    ["nih_00000001_000.png", "NIH chest X-ray: enlarged heart (PNG)"],
    ["nih_pair_after_00003610_022.png", "NIH chest X-ray with an enlarged heart, compared with an earlier image of the same patient", "nih_pair_before_00003610_000.png"],
    ["padchest_16747_3_1.jpg", "PadChest chest X-ray (JPEG, CC BY-SA 4.0)"],
    ["nih_00027426_000.png", "NIH chest X-ray: possible mass (shows safe abstention)"],
    ["rsna_cxr_pa.dcm", "DICOM chest X-ray (PA view and age read from the file)"],
    ["rsna_cxr_pa_monochrome1.dcm", "DICOM with the wrong grey-scale setting (shows the orientation check)"],
    ["test_rotated.png", "Test: rotated X-ray (should be refused)"],
    ["test_document.png", "Test: a document page (should be refused)"],
    ["test_colour.png", "Test: a colour picture (should be refused)"],
  ];
  const BAND = { likely: ["red", "Likely"], uncertain: ["amber", "Uncertain"], not_identified: ["green", "Not identified by the AI"] };
  const STATUS = { pass: ["green", "Pass"], info: ["amber", "Note"], warn: ["amber", "Warning"], fail: ["red", "Refused"] };
  const pct = (x) => (x == null || isNaN(x) ? "-" : Math.round(x * 100) + "%");
  const pill = (c, t) => `<span class="pill ${c}">${esc(t)}</span>`;
  const sideText = (f) => (!f.side ? "-" : f.side === "midline" ? "middle (no side)" : f.side === "uncertain" ? "uncertain (spread)" : `patient's ${f.side} (${pct(f.sideConf)})`);
  const zoneText = (f) => (!f.zone || f.zone === "n/a" ? "-" : f.zone === "uncertain" ? `uncertain (${pct(f.zoneConf)})` : `${f.zone} (${pct(f.zoneConf)})`);

  function S() { const s = ctx.state; if (!s.img) s.img = { seen: new Set(), r5: [], counts: { analysed: 0, refused: 0, abstained: 0, drafts: 0, unchanged: 0, edited: 0, rejected: 0 }, role: "radiologist" }; return s.img; }
  const log = (a, d, who) => ctx.log(a, d, who);

  /* ---------- loading the image AI (once) ---------- */
  let lib = null;
  async function ensureModel(status) {
    const say = (t) => { if (status) status.innerHTML = t; };
    if (M.art.ready && lib) return M.art;
    say(`<div class="result amber">Loading the image AI and its reference library (about 45 MB, once per visit). Each file's fingerprint is checked before use...</div>`);
    try {
      await M.load("", (label, got, total) => say(`<div class="result amber">Downloading ${esc(label)}: ${total > 1 ? Math.round((got / total) * 100) + "%" : "starting"}. Each file is checked against its released fingerprint.</div>`));
    } catch (e) {
      say(`<div class="result red"><p><b>The image AI could not start.</b> ${esc(e.message)}</p>${e.integrity ? "<p>This is the model integrity safeguard: a changed or damaged file is never used.</p>" : ""}</div>`);
      Core.trace("Check", e.integrity ? `Model integrity check FAILED: ${e.file}` : "Image AI failed to load.", "alert");
      if (e.integrity) log("Image AI refused to start", `integrity check failed for ${e.file}`);
      throw e;
    }
    lib = R.prepareLibrary(M.art.libEmb, M.art.library);
    log("Image AI loaded", `all artefact fingerprints verified: ${M.art.versionLine}`);
    Core.trace("Check", "Image AI loaded; model, thresholds, library and templates match their released fingerprints.", "check");
    say("");
    return M.art;
  }

  /* ---------- I1: reading a file into grey pixels ---------- */
  async function decodeToGray(bytes, name) {
    let dicom = null, img;
    const isDicom = /\.dcm$/i.test(name) || (bytes.length > 132 && bytes[128] === 68 && bytes[129] === 73 && bytes[130] === 67 && bytes[131] === 77);
    let canonPx = null; // v3.0: canonical pixel bytes (rs-px-1) for the ledger's pixel fingerprint
    const PV = global.RadProvenance;
    if (isDicom) {
      const r = I.readDicom(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
      dicom = r.meta;
      if (r.gray) { img = Object.assign({ colour: 0 }, r.gray); if (PV) canonPx = PV.pixelsFromDicom(bytes); }
      else {
        img = await bitmapToGray(new Blob([r.jpeg], { type: "image/jpeg" }));
        if (PV) canonPx = PV.pixelsFromRGBA(img.rgba, img.w, img.h, dicom.photometric || "MONOCHROME2");
        if (dicom.invert) img.gray = img.gray.map((v) => 255 - v);
      }
    } else {
      img = await bitmapToGray(new Blob([bytes], { type: /\.png$/i.test(name) ? "image/png" : "image/jpeg" }));
      if (PV) canonPx = PV.pixelsFromRGBA(img.rgba, img.w, img.h);
    }
    delete img.rgba;
    return { img, dicom, canonPx };
  }
  async function bitmapToGray(blob) {
    let bmp;
    try { bmp = await createImageBitmap(blob, { colorSpaceConversion: "none", premultiplyAlpha: "none" }); }
    catch (e) { throw new Error("This file could not be opened as an image. Use PNG, JPEG or DICOM."); }
    const c = document.createElement("canvas"); c.width = bmp.width; c.height = bmp.height;
    const g = c.getContext("2d", { willReadFrequently: true }); g.drawImage(bmp, 0, 0);
    const d = g.getImageData(0, 0, bmp.width, bmp.height).data;
    return Object.assign(I.toGray(d, bmp.width, bmp.height), { rgba: d });
  }
  /** Grey pixels -> a data URL for display (never stored or sent). */
  function grayURL(img, maxSide) {
    const sc = Math.min(1, (maxSide || 512) / Math.max(img.w, img.h)), w = Math.round(img.w * sc), hh = Math.round(img.h * sc);
    const src = document.createElement("canvas"); src.width = img.w; src.height = img.h;
    const ctx2 = src.getContext("2d"), id = ctx2.createImageData(img.w, img.h);
    for (let i = 0; i < img.gray.length; i++) { const v = img.gray[i]; id.data[i * 4] = id.data[i * 4 + 1] = id.data[i * 4 + 2] = v; id.data[i * 4 + 3] = 255; }
    ctx2.putImageData(id, 0, 0);
    const out = document.createElement("canvas"); out.width = w; out.height = hh; out.getContext("2d").drawImage(src, 0, 0, w, hh);
    return out.toDataURL("image/jpeg", 0.9);
  }

  /** Runs I1-I4 on one file. Returns a case object; stops early (refused) when a check fails. */
  async function analyseFile(bytes, name, opts) {
    opts = opts || {};
    const st = S(), c = { name, isPrior: !!opts.prior };
    c.hash = await I.sha256Bytes(bytes);
    const dec = await decodeToGray(bytes, name);
    c.img = dec.img; c.dicom = dec.dicom; c.stats = I.stats(c.img.gray);
    if (!opts.prior) c.canonPx = dec.canonPx;
    c.quality = I.qualityChecks(c.img, { fileHash: c.hash, seenHashes: st.seen }).concat(I.dicomChecks(c.dicom));
    c.view = c.dicom && c.dicom.view ? c.dicom.view : null;
    st.seen.add(c.hash);
    c.url = grayURL(c.img);
    if (c.quality.some((q) => q.status === "fail")) { c.refused = true; return c; }
    // I2: the model, plus the two model-based input checks (looks like a chest X-ray? right way up?)
    const prep = (im) => I.prepare(im.gray, im.w, im.h);
    c.out = await M.infer(prep(c.img));
    const d = R.distances(c.out.embed, lib);
    c.novelty = R.novelty(c.out.embed, lib, d);
    const thr = M.art.thresholds;
    if (c.novelty.score > thr.refuse_novelty) {
      c.quality.push({ id: "Q10", status: "fail", title: "Looks like a chest X-ray", detail: `The image is very unlike every reference chest X-ray (novelty ${c.novelty.score.toFixed(3)}, refusal level ${thr.refuse_novelty}). It may not be a chest X-ray at all.` });
      c.refused = true; return c;
    }
    c.quality.push({ id: "Q10", status: "pass", title: "Looks like a chest X-ray", detail: `Novelty ${c.novelty.score.toFixed(3)} is below the refusal level ${thr.refuse_novelty}.` });
    let better = null;
    for (const t of ["invert", "rot90", "rot180", "rot270"]) {
      const o = await M.infer(prep(I.transform(c.img, t)));
      const n = R.novelty(o.embed, lib).score;
      if (n < c.novelty.score - thr.orientation_margin && (!better || n < better.n)) better = { t, n };
    }
    const TN = { invert: "inverted (black and white swapped)", rot90: "rotated by a quarter turn", rot180: "upside down", rot270: "rotated by a quarter turn" };
    if (better) {
      c.quality.push({ id: "Q11", status: "fail", title: "Orientation", detail: `A ${better.t === "invert" ? "black-and-white swapped" : "rotated"} copy looks more like a chest X-ray (novelty ${better.n.toFixed(3)} against ${c.novelty.score.toFixed(3)}): this image is probably ${TN[better.t]}. Correct it and try again.` });
      c.refused = true; return c;
    }
    c.quality.push({ id: "Q11", status: "pass", title: "Orientation", detail: "Upright, with normal grey scale (no rotated or inverted copy looked more like a chest X-ray)." });
    c.findings = M.findings(c.out, M.art);
    c.normalDist = R.normalDistance(c.out.embed, lib, d);
    c.pattern = P.evaluate(c.findings, M.art.rules, { normalDistance: c.normalDist });
    c.decision = P.decide({ quality: c.quality, novelty: c.novelty, pattern: c.pattern, findings: c.findings, thresholds: thr });
    if (!c.decision.abstain) c.similar = R.similar(c.out.embed, lib, 5, d);
    return c;
  }

  /* ---------- tile I ---------- */
  function renderImage(p) {
    const st = S();
    const demoSel = h("select", { id: "im_demo" }, ...DEMOS.map(([f, t]) => h("option", { value: f }, t)));
    p.append(h("div", { class: "card" },
      h("h2", {}, "Image to draft report (stages I1 to I6)"),
      h("p", { class: "hint", html: "Upload a <b>de-identified adult frontal chest X-ray</b> (PNG, JPEG or basic DICOM), or pick a demo image. RadSentinel checks the image, runs an open research model <b>in this browser</b>, looks for patterns, decides whether it is safe to draft, and writes an evidence-linked draft that a radiologist must edit and sign. <b>Nothing leaves your computer.</b> Research and teaching only: the image AI is not validated for clinical use." }),
      h("div", { class: "grid2" },
        h("div", {}, h("label", { for: "im_demo" }, "Demo image"), demoSel, h("div", { class: "row" }, h("button", { class: "btn3d", type: "button", onclick: runDemo }, "Analyse the demo image"))),
        h("div", {}, h("label", {}, "Or your own file"),
          h("div", { class: "row" },
            h("label", { class: "btn3d light", style: "cursor:pointer" }, "Choose an X-ray", h("input", { type: "file", id: "im_file", accept: ".png,.jpg,.jpeg,.dcm,image/png,image/jpeg,application/dicom", style: "display:none", onchange: (e) => runFile(e.target.files[0]) })),
            h("label", { class: "btn3d small light", style: "cursor:pointer" }, "Add an earlier image (prior)", h("input", { type: "file", accept: ".png,.jpg,.jpeg,.dcm", style: "display:none", onchange: (e) => runPrior(e.target.files[0]) }))))),
      h("div", { class: "grid2" },
        h("div", {}, h("label", { for: "im_ind" }, "Clinical question (optional)"), h("input", { id: "im_ind", style: "width:100%", placeholder: "e.g. Breathless, ? effusion", value: st.indication || "" })),
        h("div", {}, h("label", { for: "im_role" }, "I am using this as (changes the screen only, not a security control)"),
          h("select", { id: "im_role", onchange: (e) => { st.role = e.target.value; } }, ...[["radiologist", "Radiologist"], ["trainee", "Trainee (sign-off goes to a supervisor)"], ["safety", "Clinical safety officer"]].map(([v, t]) => { const o = h("option", { value: v }, t); if (st.role === v) o.selected = true; return o; })))),
      h("label", { class: "check" }, h("input", { type: "checkbox", id: "im_ok" }), " I confirm this is a de-identified, adult, frontal chest X-ray (second line of defence; the automatic checks come first)."),
      h("div", { id: "im_status" }),
      colab()));
    p.append(h("div", { id: "im_out", "data-nocount": "1" }));
    p.append(accuracyCard());
    if (st.cur) show(st.cur);
  }
  const colab = () => (ctx.colabBtn ? ctx.colabBtn("I (image AI)") : "");

  async function runDemo() {
    const f = $("#im_demo").value, d = DEMOS.find((x) => x[0] === f);
    const get = async (n) => new Uint8Array(await (await fetch("data/imaging/demo/" + n)).arrayBuffer());
    await go(async () => {
      const bytes = await get(f);
      S().prior = null;
      if (d && d[2]) { const pb = await get(d[2]); return { bytes, name: f, prior: { bytes: pb, name: d[2] } }; }
      return { bytes, name: f };
    }, true);
  }
  async function runFile(file) { if (!file) return; await go(async () => ({ bytes: new Uint8Array(await file.arrayBuffer()), name: file.name }), false); }
  async function runPrior(file) {
    if (!file) return;
    const st = S();
    if (!st.cur || st.cur.refused) { $("#im_status").innerHTML = `<div class="result amber">Analyse the current image first, then add the earlier one.</div>`; return; }
    await go(async () => ({ bytes: st.curBytes, name: st.cur.name, prior: { bytes: new Uint8Array(await file.arrayBuffer()), name: file.name } }), false);
  }

  async function go(getInput, isDemo) {
    const st = S(), status = $("#im_status");
    if (!isDemo && !$("#im_ok").checked) { status.innerHTML = `<div class="result amber">Please tick the confirmation box first.</div>`; return; }
    st.indication = ($("#im_ind") || {}).value || "";
    try {
      await ensureModel(status);
      status.innerHTML = `<div class="result amber">Checking and analysing the image (about 5 model runs, including the orientation check)...</div>`;
      const inp = await getInput();
      const c = await analyseFile(inp.bytes, inp.name);
      st.cur = c; st.curBytes = inp.bytes; st.draft = null; st.signed = null;
      st.counts.analysed++;
      Core.trace("Perceive", `Image ${c.name}: ${c.quality.filter((q) => q.status === "warn").length} warning(s), ${c.refused ? "refused" : "analysed"}.`);
      if (c.refused) {
        st.counts.refused++;
        log("Image refused at the quality gate", `${c.name} (file sha256 ${c.hash.slice(0, 16)}...): ${c.quality.filter((q) => q.status === "fail").map((q) => q.title).join(", ")}; versions: ${M.art.versionLine}`);
      } else {
        if (inp.prior) {
          const pc = await analyseFile(inp.prior.bytes, inp.prior.name, { prior: true });
          st.prior = pc;
          c.priorCmp = pc.refused ? { ok: false, problems: ["The earlier image failed the quality checks, so no comparison was made."], rows: [] }
            : R.comparePrior({ findings: c.findings, quality: c.quality, dicom: c.dicom, embed: c.out.embed, stats: c.stats }, { findings: pc.findings, quality: pc.quality, dicom: pc.dicom, embed: pc.out.embed, stats: pc.stats });
        }
        if (c.decision.abstain) {
          st.counts.abstained++;
          addR5({ kind: "Abstention", detail: c.decision.reasons.join(" "), severity: "not classified", auto: true });
        }
        log("Image analysed (I1-I4)", `${c.name} (file sha256 ${c.hash.slice(0, 16)}...): ${c.findings.filter((f) => f.band === "likely").map((f) => f.word).join(", ") || "no likely finding"}; patterns ${c.pattern.patterns.map((x) => x.id).join(",") || "none"}${c.pattern.unexpected.length ? "; unexpected " + c.pattern.unexpected.map((x) => x.id).join(",") : ""}; novelty ${c.novelty.score.toFixed(3)}/${c.novelty.threshold}; decision ${c.decision.abstain ? "ABSTAIN" : "draft"}; versions: ${M.art.versionLine}`);
        if (!c.decision.abstain) makeDraft(c);
      }
      // v3.0: record consent (demo), an access check, the image and the AI result on the provenance ledger (tile B)
      let lk = null;
      if (global.RadLedgerUI) { try { lk = await global.RadLedgerUI.onAnalysed(c, inp.bytes); } catch (e) { lk = null; Core.trace("Check", "Provenance ledger: " + e.message, "alert"); } }
      status.innerHTML = "";
      show(c);
      const lc = lk && global.RadLedgerUI.caseCard(lk); if (lc && $("#im_out")) $("#im_out").append(lc);
    } catch (e) {
      if (!e.integrity) status.innerHTML = `<div class="result red">${esc(e.message || String(e))}</div>`;
    }
  }

  function makeDraft(c) {
    const st = S();
    const d = W.draft({ findings: c.findings, pattern: c.pattern, prior: c.priorCmp, view: c.view || "frontal", indication: st.indication || "Not provided.", model: M.art.meta.model }, M.art.templates);
    st.draft = d; st.draftFields = W.fields(d); st.counts.drafts++;
    // make the draft available to tiles R1 and R2 (report check and AI vs radiologist)
    const name = "AI draft from the uploaded image (tile I)";
    global.RadSamples.REPORTS[name] = { text: W.toText(d), ctx: { exam: "chest x-ray", aiDraft: true, prior: !!(c.priorCmp && c.priorCmp.ok) },
      ai: c.findings.filter((f) => f.band !== "not_identified").map((f) => `${f.word}, ${f.side === "right" || f.side === "left" ? f.side : "none"}, ${f.p.toFixed(2)}`).join("\n") };
    log("AI draft written (I6)", `template ${d.templateVersion}; ${Object.keys(d.sentences).length} evidence-linked sentences`);
  }

  /* ---------- showing the result ---------- */
  function show(c) {
    const out = $("#im_out"); if (!out) return;
    out.innerHTML = "";
    const st = S();
    const qrows = c.quality.map((q) => `<tr><td>${pill(...STATUS[q.status])}</td><td><b>${esc(q.title)}</b></td><td>${esc(q.detail)}</td></tr>`).join("");
    const dm = c.dicom ? `<p class="hint">DICOM: ${esc(c.dicom.transferSyntax)}; modality ${esc(c.dicom.modality || "?")}, body part ${esc(c.dicom.bodyPart || "?")}, view ${esc(c.dicom.view || "?")}, age ${c.dicom.age != null ? c.dicom.age : "?"}, sex ${esc(c.dicom.sex || "?")}. Identifying fields: ${c.dicom.identifiers.length ? c.dicom.identifiers.map((x) => `${esc(x)} <code>*****</code>`).join(", ") : "none found"} (masked, never stored).</p>` : "";
    const imgBox = h("div", { class: "card" }, h("h3", {}, c.name),
      h("div", { style: "position:relative;display:inline-block;max-width:100%" },
        h("img", { id: "im_img", src: c.url, alt: "The uploaded X-ray", style: "display:block;max-width:100%;max-height:440px;border-radius:6px" }),
        h("canvas", { id: "im_heat", width: 224, height: 224, style: "position:absolute;inset:0;width:100%;height:100%;opacity:.45;pointer-events:none;display:none" })),
      h("p", { class: "hint", id: "im_heatcap" }, "Tap a finding to show its heat map. The patient's right is on the left of the image."));
    out.append(h("div", { class: "grid2" }, imgBox, h("div", { class: "card", html: `<h3>I1. Input and quality gate</h3>${dm}<table class="data"><tr><th>Result</th><th>Check</th><th>Detail</th></tr>${qrows}</table>` })));
    if (c.refused) {
      out.append(h("div", { class: "result red", html: `<p><b>Refused.</b> This image was not analysed. ${esc(c.quality.filter((q) => q.status === "fail").map((q) => q.detail).join(" "))}</p><p>No AI result and no draft are produced for refused images. The refusal is recorded in the audit trail (tile R4).</p>` }));
      return;
    }
    // I2 findings
    const rowOf = (f) => `<tr data-i="${f.i}" class="${f.cam ? "clickable" : ""}" style="${f.cam ? "cursor:pointer" : ""}"><td>${esc(f.name)}${f.critical ? ' <span class="hint">(critical)</span>' : ""}</td><td>${esc(f.family)}</td><td>${f.p.toFixed(2)}</td><td>${pill(...BAND[f.band])}</td><td>${esc(sideText(f))}</td><td>${esc(zoneText(f))}</td></tr>`;
    const head = "<tr><th>Finding</th><th>Group</th><th>Score</th><th>Band</th><th>Side</th><th>Zone</th></tr>";
    const top = c.findings.filter((f) => f.band !== "not_identified"), rest = c.findings.filter((f) => f.band === "not_identified");
    const rows = top.map(rowOf).join("") || `<tr><td colspan="6">No finding is likely or uncertain.</td></tr>`;
    const shown = top.length;
    out.append(h("div", { class: "card", html: `<h3>I2. Pattern recognition and localisation</h3><p class="hint">18 findings from the open TorchXRayVision model. Scores are adjusted so that 0.5 is the model's published operating point. <b>Likely</b>: at or above a per-finding level set for about 95% specificity; <b>uncertain</b>: between the operating point and that level; <b>not identified by the AI</b>: below the operating point. That is never the same as "absent". Side and zone come from the 5 hottest cells of the heat map; when the heat is spread, they are shown as uncertain rather than guessed.</p><p>${shown} of 18 findings are likely or uncertain.</p><table class="data" id="im_ftab">${head}${rows}</table><details><summary style="cursor:pointer">The ${rest.length} findings not identified by the AI</summary><table class="data">${head}${rest.map(rowOf).join("")}</table></details>` }));
    out.querySelectorAll("#im_ftab tr[data-i]").forEach((tr) => tr.addEventListener("click", () => heat(c, Number(tr.dataset.i))));
    // I3 patterns
    const pat = c.pattern;
    const pr = pat.patterns.map((x) => `<div class="result ${x.priority === "critical" ? "red" : x.priority === "urgent" ? "amber" : "green"}"><p><b>${esc(x.id)}. ${esc(x.name)}</b> ${pill(x.priority === "critical" ? "red" : "amber", x.priority)}</p><p>${esc(x.why)} ${esc(x.prompt)}</p><p class="hint">Evidence: ${x.evidence.map((e) => `${esc(e.word)} ${e.p.toFixed(2)}${e.side && e.side !== "midline" ? ", " + esc(e.side) : ""}`).join("; ")}. Relationship: ${esc(x.relation)}.</p></div>`).join("");
    const ux = pat.unexpected.map((u) => `<div class="result red"><p><b>${esc(u.id)}. ${esc(u.name)}</b>: ${esc(u.why)}</p>${u.evidence.length ? `<p class="hint">Unexplained: ${u.evidence.map((e) => esc(e.word)).join(", ")}</p>` : ""}${u.distance ? `<p class="hint">Distance to the nearest normal reference cases ${u.distance.score.toFixed(3)} (normal range up to ${u.distance.threshold.toFixed(3)}).</p>` : ""}</div>`).join("");
    out.append(h("div", { class: "card", html: `<h3>I3. Pattern intelligence</h3><p class="hint">Known combinations that radiologists recognise (rules reviewed as plain data), the relationship inside each (for example the same side), and unexpected patterns. Patterns are prompts for review, never diagnoses.</p>${pr || "<p>No known combination of likely findings.</p>"}${ux}${pat.nearMisses.length ? `<p class="hint">Near misses: ${pat.nearMisses.map(esc).join(" ")}</p>` : ""}` }));
    // I4 decision
    const n = c.novelty;
    out.append(h("div", { class: "card", html: `<h3>I4. Novelty and safe abstention</h3><p>Novelty score <b>${n.score.toFixed(3)}</b> (mean distance to the 5 nearest of ${lib.n} reference X-rays); RadSentinel abstains above <b>${n.threshold.toFixed(3)}</b>, the 99th percentile of the reference cases scored against each other.</p>${c.decision.abstain ? `<div class="result red"><p>${pill("red", "RadSentinel abstains")} <b>No draft is written.</b> The case is passed to the radiologist to report in the usual way.</p><ul>${c.decision.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul><p class="hint">Recorded in the audit trail and the discrepancy log (tile R5) as an abstention.</p></div>` : `<div class="result green"><p>${pill("green", "Safe to draft")} The image is familiar, passed every check, shows no unexplained pattern and has fewer than two uncertain critical findings.</p></div>`}` }));
    if (c.decision.abstain) return;
    // I5 similar cases and prior comparison
    const sim = c.similar;
    const cards = sim.results.map((r) => `<div style="display:inline-block;width:150px;margin:4px;vertical-align:top;font-size:.85em"><img src="data/imaging/reference/${esc(r.thumb)}" alt="Reference case ${esc(r.id)}" style="width:128px;height:128px;object-fit:cover;border-radius:4px;background:#000"><br><b>${pct(r.similarity)} similar</b><br>Label: ${esc(r.finding.replace(/\|/g, ", "))}<br><span class="hint">${esc(r.collection.split(" (")[0])}; ${esc(r.licence)}${r.source ? `; <a href="${esc(r.source)}" target="_blank" rel="noopener">source</a>` : ""}</span></div>`).join("");
    let prior = "";
    if (c.priorCmp) prior = c.priorCmp.ok ? `<h3>Comparison with the earlier image</h3><p class="hint">${esc(c.priorCmp.note)}</p>${c.priorCmp.rows.length ? "" : "<p>No finding was at or above the operating point at either time.</p>"}<table class="data"><tr><th>Finding</th><th>Before</th><th>Now</th><th>Change</th></tr>${c.priorCmp.rows.map((r) => `<tr><td>${esc(r.name)}</td><td>${r.before.toFixed(2)}</td><td>${r.now.toFixed(2)}</td><td>${pill(r.status === "new" || r.status === "increased" ? "red" : r.status === "stable" ? "green" : "amber", r.status)}</td></tr>`).join("")}</table>`
      : `<div class="result amber"><p><b>No comparison made.</b></p><ul>${c.priorCmp.problems.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>`;
    out.append(h("div", { class: "card", html: `<h3>I5. Similar reference cases</h3><p class="hint"><b>A similar-looking case is not the same disease.</b> These are the closest of ${lib.n} openly licensed reference X-rays, one per patient, with their sources' own labels (NIH labels were mined from reports by software and contain errors).${sim.copiesExcluded ? ` ${sim.copiesExcluded} exact copy of this image in the library was excluded.` : ""}</p><div>${cards}</div>${prior}` }));
    showDraft(c, out);
  }

  /** Draws one finding's heat map over the image (an attention cue, not evidence). */
  function heat(c, i) {
    const f = c.findings.find((x) => x.i === i), cv = $("#im_heat");
    if (!f || !f.cam || !cv) return;
    const img = $("#im_img"), side = Math.min(c.img.w, c.img.h);
    // the model saw the centre square: place the heat map over that square
    const sx = (c.img.w - side) / 2 / c.img.w, sy = (c.img.h - side) / 2 / c.img.h;
    cv.style.inset = "auto"; // clear the initial inset first: setting it after left/top would reset them
    Object.assign(cv.style, { display: "block", left: sx * 100 + "%", top: sy * 100 + "%", width: (side / c.img.w) * 100 + "%", height: (side / c.img.h) * 100 + "%" });
    const g = cv.getContext("2d"), id = g.createImageData(224, 224);
    const mx = Math.max(...f.cam), mn = Math.min(...f.cam), span = Math.max(1e-6, mx - mn);
    for (let y = 0; y < 224; y++) for (let x = 0; x < 224; x++) {
      // bilinear sample of the 7x7 map
      const fx = Math.min(6, Math.max(0, (x + 0.5) / 32 - 0.5)), fy = Math.min(6, Math.max(0, (y + 0.5) / 32 - 0.5));
      const x0 = Math.floor(fx), y0 = Math.floor(fy), x1 = Math.min(6, x0 + 1), y1 = Math.min(6, y0 + 1), ax = fx - x0, ay = fy - y0;
      const v = ((f.cam[y0 * 7 + x0] * (1 - ax) + f.cam[y0 * 7 + x1] * ax) * (1 - ay) + (f.cam[y1 * 7 + x0] * (1 - ax) + f.cam[y1 * 7 + x1] * ax) * ay - mn) / span;
      const k = (y * 224 + x) * 4;
      id.data[k] = Math.round(255 * Math.min(1, v * 2)); id.data[k + 1] = Math.round(255 * Math.max(0, 1 - Math.abs(v - 0.5) * 2)); id.data[k + 2] = Math.round(255 * Math.max(0, 1 - v * 2)); id.data[k + 3] = Math.round(255 * Math.max(0, v - 0.25) / 0.75);
    }
    g.putImageData(id, 0, 0);
    $("#im_heatcap").innerHTML = `Heat map for <b>${esc(f.name)}</b> (score ${f.p.toFixed(2)}): where the model looked. <b>An attention cue, not evidence of disease.</b> Side: ${esc(sideText(f))}; zone: ${esc(zoneText(f))}. The patient's right is on the left of the image.`;
    if (img) img.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  /* ---------- I6: the evidence-linked draft, confirmation and sign-off ---------- */
  function showDraft(c, out) {
    const st = S(), d = st.draft; if (!d) return;
    const sec = d.sections;
    const sent = (arr) => arr.map((s) => `<li><a href="#" class="ev" data-id="${s.id}">${esc(s.text)}</a></li>`).join("");
    const crit = W.criticalsToConfirm(c.findings);
    const card = h("div", { class: "card" });
    card.innerHTML = `<h3>I6. Evidence-linked draft</h3>
      <div class="result amber"><p><b>${esc(d.banner)}</b> until a radiologist edits, confirms and signs it.</p></div>
      <p class="hint">Every sentence comes from a fixed, reviewed template and is linked to its evidence: tap one to see the score, band, side, zone and pattern behind it.</p>
      <p><b>Examination:</b> ${esc(sec.exam)}<br><b>Clinical question:</b> ${esc(sec.indication)}<br><b>Technique:</b> ${esc(sec.technique)}<br><b>${esc(sec.comparison)}</b></p>
      <p><b>Findings</b></p><ul>${sent(sec.findings)}</ul><p><b>Impression</b></p><ul>${sent(sec.impression)}</ul><p><b>Recommendation</b></p><ul>${sent(sec.recommendations)}</ul>
      <div id="im_ev"></div>`;
    out.append(card);
    card.querySelectorAll("a.ev").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); evidence(c, d.sentences[a.dataset.id]); }));
    // R1 check of the unedited draft
    const chk = RA.checkReport(W.toText(d), { exam: "chest x-ray", aiDraft: true, prior: !!(c.priorCmp && c.priorCmp.ok) });
    const forRad = chk.issues.filter((i) => i.rule === "U1" || i.rule === "K1"), own = chk.issues.filter((i) => i.rule !== "U1" && i.rule !== "K1");
    card.append(h("div", { class: "result " + (own.length ? "red" : "green"), html: `<p><b>R1 report check of the draft:</b> ${own.length ? `${own.length} problem(s) in the draft itself: ${own.map((i) => esc(i.title)).join("; ")}` : "no problems of the draft's own making."}</p>${forRad.length ? `<p class="hint">For the radiologist to resolve at sign-off: ${forRad.map((i) => esc(i.title)).join("; ")}.</p>` : ""}<p class="hint">Open tile R1 or R2 and choose "AI draft from the uploaded image (tile I)" for the full check and the AI-versus-report comparison.</p>` }));
    // editing, confirmation and sign-off
    const f = st.draftFields;
    const ta = (id, label, v) => h("div", {}, h("label", { for: id }, label), h("textarea", { id, style: "width:100%;min-height:110px" }, v));
    const confirmRows = crit.map((x) => h("div", { class: "row", style: "align-items:center" },
      h("span", { style: "min-width:220px" }, `${x.name} (AI: ${BAND[x.band][1].toLowerCase()}, ${x.p.toFixed(2)})`),
      h("label", { class: "check" }, h("input", { type: "radio", name: "cf_" + x.label, value: "present" }), " Present"),
      h("label", { class: "check" }, h("input", { type: "radio", name: "cf_" + x.label, value: "absent" }), " Absent")));
    const role = st.role;
    const sign = h("div", { class: "card" }, h("h3", {}, role === "trainee" ? "Edit, confirm and submit for supervisor sign-off" : "Edit, confirm and sign"),
      h("p", { class: "hint" }, "Edit the three fields as you would your own report. Every critical finding must be marked present or absent by you before sign-off, whatever the AI said. Use a made-up name when testing."),
      ta("ed_find", "Findings", f.findings), ta("ed_imp", "Impression", f.impression), ta("ed_rec", "Recommendation", f.recommendations),
      h("h3", {}, "Critical findings: your decision"), ...confirmRows,
      h("div", { class: "grid2" },
        h("div", {}, h("label", { for: "sg_name" }, role === "trainee" ? "Trainee" : "Radiologist"), h("input", { id: "sg_name", placeholder: "e.g. Dr A. Example" })),
        h("div", {}, h("label", { for: "sg_dec" }, "Decision"), h("select", { id: "sg_dec" }, ...["Accept the draft", "Reject the draft (I will report from scratch)"].map((t) => h("option", { value: t }, t))))),
      h("div", { class: "row" }, h("button", { class: "btn3d gold", type: "button", onclick: () => signOff(c, crit) }, role === "trainee" ? "Submit and record" : "Sign and record")),
      h("div", { id: "sg_out" }));
    out.append(sign);
    if (st.signed) showSigned(st.signed);
  }

  function evidence(c, ev) {
    const box = $("#im_ev"); if (!box || !ev) return;
    let html = "";
    if (ev.kind === "finding" || ev.kind === "not_identified") {
      const f = c.findings.find((x) => x.label === ev.label);
      html = `<b>${esc(f.name)}</b>: score ${f.p.toFixed(3)}, band ${esc(BAND[f.band][1])}${f.side ? `, side ${esc(sideText(f))}, zone ${esc(zoneText(f))}` : ""}. Likely level for this finding: ${M.art.thresholds.likely[f.label]}; operating point 0.5.${f.cam ? " The heat map is now shown on the image." : ""}`;
      if (f.cam) heat(c, f.i);
    } else if (ev.kind === "borderline") html = `Borderline scores: ${ev.labels.map((x) => `${esc(M.DISPLAY[x.label])} ${x.p.toFixed(3)}`).join("; ")}. Each is just above the operating point and below its likely level.`;
    else if (ev.kind === "pattern") html = `Pattern ${esc(ev.id)}: ${ev.evidence.map((e) => `${esc(e.word)} ${e.p.toFixed(2)}${e.side ? " (" + esc(e.side) + ")" : ""}`).join(", ")}. Relationship: ${esc(ev.relation)}. Rules version ${esc(M.art.rules.version)}.`;
    else if (ev.kind === "prior") html = `Earlier image score ${ev.before.toFixed(2)}, now ${ev.now.toFixed(2)} (${esc(ev.status)}). Score comparison only.`;
    else if (ev.kind === "recommendation") html = `Fixed recommendation for ${esc(M.DISPLAY[ev.label] || ev.label)} (templates ${esc(M.art.templates.version)}).`;
    else html = `Fixed wording from templates ${esc(M.art.templates.version)}; not linked to a single score.`;
    box.innerHTML = `<div class="result green"><p class="hint">Evidence</p><p>${html}</p></div>`;
  }

  // R1 finding keys that correspond to the model's critical outputs, for consistency checks at sign-off.
  const R1KEY = { Pneumothorax: "pneumothorax", Mass: "malignancy", Fracture: "fracture" };

  function signOff(c, crit) {
    const st = S(), outEl = $("#sg_out");
    const name = ($("#sg_name").value || "").trim();
    if (!name) { outEl.innerHTML = `<div class="result amber">Enter your name first.</div>`; return; }
    const decision = $("#sg_dec").value, reject = /^Reject/.test(decision);
    const conf = {}; const missing = [];
    crit.forEach((x) => { const r = document.querySelector(`input[name="cf_${x.label}"]:checked`); if (r) conf[x.label] = r.value; else missing.push(x.name); });
    if (!reject && missing.length) { outEl.innerHTML = `<div class="result red">Hard safety rule: confirm every critical finding first (${esc(missing.join(", "))}).</div>`; Core.trace("Check", "Sign-off blocked: critical findings not confirmed.", "alert"); return; }
    const fin = { findings: $("#ed_find").value, impression: $("#ed_imp").value, recommendations: $("#ed_rec").value };
    const dif = W.diff(st.draftFields, fin);
    const text = W.toText(st.draft, fin, { final: true });
    if (!reject) {
      const chk = RA.checkReport(text, { exam: "chest x-ray", prior: !!(c.priorCmp && c.priorCmp.ok) });
      // confirmation must match the report text
      const clash = [];
      Object.entries(R1KEY).forEach(([lab, key]) => {
        if (!conf[lab]) return;
        const pos = chk.findings.some((m) => m.key === key && m.status !== "negated");
        if (conf[lab] === "absent" && pos) clash.push(`you marked ${M.DISPLAY[lab].toLowerCase()} absent, but the report still mentions it`);
        if (conf[lab] === "present" && !pos) clash.push(`you marked ${M.DISPLAY[lab].toLowerCase()} present, but the report does not state it`);
      });
      const serious = chk.issues.filter((i) => i.sev === "critical" || i.sev === "high");
      if (clash.length || serious.length) {
        outEl.innerHTML = `<div class="result red"><p><b>Hard safety rule: this report cannot be signed yet.</b></p><ul>${clash.map((x) => `<li>${esc(x)}</li>`).join("")}${serious.map((i) => `<li>${esc(i.title)}: ${esc(i.fix)}</li>`).join("")}</ul></div>`;
        Core.trace("Check", "Sign-off blocked by the R1 check or a confirmation mismatch.", "alert"); return;
      }
    }
    const kind = reject ? "rejected" : dif.unchanged ? "unchanged" : "edited";
    st.counts[kind]++;
    const conflines = Object.entries(conf).map(([k, v]) => `${k} ${v}`).join(", ");
    const e = log(st.role === "trainee" ? "Trainee report submitted for supervisor sign-off" : "Radiologist sign-off (image draft)", `${decision}; ${kind}${dif.changed.length ? " (" + dif.changed.join(", ") + ")" : ""}; criticals: ${conflines || "-"}; file sha256 ${c.hash.slice(0, 16)}...; versions: ${M.art.versionLine}`, name);
    // R5 entries: every edit and every disagreement with the AI on a critical finding
    if (kind === "edited") addR5({ kind: "Draft edited", detail: `Changed: ${dif.changed.join(", ")}`, severity: "not classified" });
    if (kind === "rejected") addR5({ kind: "Draft rejected", detail: "The radiologist chose to report from scratch.", severity: "not classified" });
    crit.forEach((x) => {
      const v = conf[x.label]; if (!v) return;
      if (v === "present" && x.band === "not_identified") addR5({ kind: "AI missed a critical finding", detail: `${x.name}: confirmed present; AI score ${x.p.toFixed(2)} (not identified).`, severity: "significant" });
      if (v === "absent" && x.band === "likely") addR5({ kind: "AI false alarm (critical)", detail: `${x.name}: confirmed absent; AI score ${x.p.toFixed(2)} (likely).`, severity: "minor" });
      if (v === "present" && x.band === "uncertain") addR5({ kind: "Uncertain critical finding confirmed present", detail: `${x.name}: AI score ${x.p.toFixed(2)}.`, severity: "not classified" });
    });
    st.signed = { kind, decision, name, time: e.time, seq: e.seq, text, fin, conf, reject };
    const signedNow = st.signed;
    if (!reject && global.RadLedgerUI) {
      global.RadLedgerUI.onSigned(c, signedNow, fhirFor(signedNow, c)).then((r) => {
        const o = $("#sg_out"); if (!o || !r) return;
        o.append(h("div", { class: "result " + (r.ok ? "green" : "red"), html: r.ok ? `<p>${pill("green", "On the ledger")} Report version ${r.version} recorded at block ${r.block}, signed with the radiologist certificate of <code>${esc(r.pseud)}</code> (a pseudonym) and endorsed by ${esc(r.endorsers.join(", "))}. Open tile B to verify the saved report.</p>` : `<p>${pill("red", "Not recorded on the ledger")} ${esc(r.reason)}</p><p class="hint">The ledger refuses new work on a study whose consent was withdrawn or which was erased.</p>` }));
      }).catch((err) => Core.trace("Check", "Provenance ledger: " + err.message, "alert"));
    }
    if (!reject) {
      const rn = "Signed report from the uploaded image (tile I)";
      global.RadSamples.REPORTS[rn] = { text, ctx: { exam: "chest x-ray", prior: !!(c.priorCmp && c.priorCmp.ok) }, ai: global.RadSamples.REPORTS["AI draft from the uploaded image (tile I)"].ai };
    }
    showSigned(st.signed);
  }

  function showSigned(s) {
    const outEl = $("#sg_out"); if (!outEl) return;
    outEl.innerHTML = `<div class="result green"><p>Recorded as audit entry #${s.seq} at ${esc(s.time)}: <b>${esc(s.decision)}</b> (${esc(s.kind)}).</p>${s.reject ? "" : "<p>The signed report can be saved below. Disagreements and edits are listed in tile R5.</p>"}</div>`;
    if (s.reject) return;
    outEl.append(h("div", { class: "row" },
      h("button", { class: "btn3d small", type: "button", onclick: () => printReport(s) }, "Save as PDF (print)"),
      h("button", { class: "btn3d small light", type: "button", onclick: () => saveFHIR(s) }, "Save FHIR-shaped JSON")));
  }
  function printReport(s) {
    const c = S().cur, w = global.open("", "_blank");
    if (!w) { alertBox("Allow pop-ups for this page to save the PDF."); return; }
    w.document.write(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>RadSentinel signed report</title><style>body{font:12pt/1.45 Georgia,serif;max-width:720px;margin:30px auto;padding:0 20px}pre{white-space:pre-wrap;font:inherit}.f{font:9pt Arial;color:#555;border-top:1px solid #aaa;margin-top:20px;padding-top:6px}</style></head><body><h2>Chest X-ray report</h2><pre>${esc(s.text)}</pre><p>Signed by ${esc(s.name)} at ${esc(s.time)} (audit entry #${s.seq}).</p><p class="f">RadSentinel research and teaching demonstrator. Not a medical record. AI-drafted, edited and signed by a person. Image file SHA-256 ${esc(c.hash)}. Artefact versions: ${esc(M.art.versionLine)}.</p><script>window.onload=function(){window.print()}<\/script></body></html>`);
    w.document.close();
    log("Signed report exported", "PDF (print)");
  }
  function alertBox(t) { const o = $("#sg_out"); if (o) o.append(h("div", { class: "result amber" }, t)); }
  /** The FHIR-shaped report for a signed report: the same object is saved and (as a commitment) put on the ledger. */
  function fhirFor(s, c) {
    const imp = s.fin.impression.split("\n").filter(Boolean).join(" ");
    return W.toFHIR({ status: "final", text: s.text, conclusion: imp, radiologist: s.name, time: s.time, versions: M.art.versionLine, imageHash: c.hash, aiAssisted: `AI-drafted (${s.kind}) and signed by a person` });
  }
  function saveFHIR(s) {
    const c = S().cur;
    const obj = fhirFor(s, c);
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/fhir+json" });
    const a = h("a", { href: URL.createObjectURL(blob), download: "RadSentinel_DiagnosticReport.json" }); document.body.append(a); a.click(); a.remove();
    log("Signed report exported", "FHIR-shaped DiagnosticReport (saved locally, not sent)");
  }

  /* ---------- accuracy of the image AI on the NIH test set ---------- */
  function accuracyCard() {
    const box = h("details", { class: "card" }, h("summary", { style: "cursor:pointer;font-weight:600" }, "How accurate is the image AI? (measured on public NIH images; research, not validated)"), h("div", { id: "im_acc" }, "Open to calculate."));
    box.addEventListener("toggle", () => { if (box.open) accuracy(); });
    return box;
  }
  let accCache = null;
  async function accuracy() {
    const el = $("#im_acc"); if (!el) return;
    if (!accCache) {
      el.textContent = "Calculating...";
      const [csv, thr, meta, loc] = await Promise.all(["data/imaging/nih_test_scores.csv", "data/imaging/thresholds.json", "models/model_meta.json", "data/imaging/nih_test_localisation.json"].map((u) => fetch(u).then((r) => (u.endsWith(".csv") ? r.text() : r.json()))));
      accCache = imageAccuracy(csv, thr, meta, loc);
      accCache.safety = await fetch("data/imaging/safety_evaluation.json").then((r) => (r.ok ? r.json() : null)).catch(() => null);
    }
    const a = accCache, ci = (x) => (x ? `<span class="hint">(${pct(x[0])}-${pct(x[1])})</span>` : "");
    const rows = a.rows.map((r) => `<tr><td>${esc(M.DISPLAY[r.label] || r.label)}</td><td>${r.pos}</td>${r.pos ? `<td>${pct(r.sens)} ${ci(r.sensCI)}</td><td>${pct(r.spec)} ${ci(r.specCI)}</td><td>${r.auc != null ? r.auc.toFixed(2) : "-"}</td><td>${pct(r.likelySens)}</td>` : `<td colspan="4">not yet measured (no NIH label)</td>`}</tr>`).join("");
    el.innerHTML = `<p class="hint">${a.n} held-out NIH ChestX-ray14 images from ${a.patients} patients (odd patient numbers; even ones were used to set the thresholds). NIH labels were mined from reports by software and contain errors, and the model was partly trained on NIH images, so these figures are likely <b>optimistic</b> and are <b>not a clinical validation</b>.</p>
      <table class="data"><tr><th>Finding</th><th>Positives</th><th>Sensitivity at the operating point</th><th>Specificity</th><th>AUROC</th><th>Sensitivity at the "likely" level</th></tr>${rows}</table>
      <p><b>Side of the finding</b> (${a.side.n} NIH boxes with a clear side): correct ${pct(a.side.acc)} ${ci(a.side.ci)} when a side was given; side given in ${pct(a.side.decided)} (shown as uncertain otherwise). <b>Zone</b>: correct ${pct(a.zone.acc)} when a zone was given (${pct(a.zone.decided)}).</p>
      ${a.safety ? `<p><b>Refusal and abstention, measured with the full pipeline in a browser</b> (${esc(a.safety.created)}): normal NIH images (${a.safety.groups.normal.n}) were drafted ${pct(a.safety.groups.normal.drafted)}, abstained ${pct(a.safety.groups.normal.abstained)}, refused ${pct(a.safety.groups.normal.refused)}, so the <b>unnecessary-abstention rate is ${pct(a.safety.unnecessary_abstention)}</b>. Abnormal NIH images (${a.safety.groups.abnormal.n}): drafted ${pct(a.safety.groups.abnormal.drafted)}, abstained ${pct(a.safety.groups.abnormal.abstained)}. Unfamiliar images (${a.safety.groups.unfamiliar.n}: figures, logos, CT slices, rotated, upside-down and inverted X-rays, noise, documents): refused ${pct(a.safety.groups.unfamiliar.refused)}, abstained ${pct(a.safety.groups.unfamiliar.abstained)}; <b>unsafe acceptance ${pct(a.safety.unsafe_acceptance)}</b>${a.safety.groups.unfamiliar.drafted_files && a.safety.groups.unfamiliar.drafted_files.length ? ` (${a.safety.groups.unfamiliar.drafted_files.map(esc).join(", ")})` : ""}. Small samples: treat these as indications, not proof.</p>` : ""}
      <p class="hint">Critical-uncertainty rule alone on all ${a.n} images: ${pct(a.abstainNormal)} of normal and ${pct(a.abstainAbnormal)} of abnormal images would abstain.</p>
      <p class="hint">To use these results in the accuracy monitor (tile R3), press below and pick a finding.</p>`;
    const sel = h("select", { id: "im_accf" }, ...a.rows.filter((r) => r.pos >= 10).map((r) => h("option", { value: r.label }, M.DISPLAY[r.label] || r.label)));
    el.append(h("div", { class: "row" }, sel, h("button", { class: "btn3d small", type: "button", onclick: () => toR3(sel.value) }, "Send to the accuracy monitor (R3)")));
  }
  /** Per-finding accuracy on the NIH reporting half. Also used by tests (exported). */
  function imageAccuracy(csv, thr, meta, loc) {
    const lines = csv.trim().split(/\r?\n/), cols = lines[0].split(",");
    const rows = lines.slice(1).map((l) => { const v = l.split(","), o = {}; cols.forEach((c, i) => (o[c] = v[i])); return o; }).filter((r) => r.in_test === "1" && Number(r.patient) % 2 === 1);
    const out = meta.labels.map((label) => {
      const y = rows.map((r) => r.labels.split("|").includes(label) ? 1 : 0), p = rows.map((r) => Number(r[label]));
      const pos = y.reduce((s, x) => s + x, 0);
      if (!pos) return { label, pos: 0 };
      const cases = p.map((s, i) => ({ ai_score: s, truth: y[i] }));
      const m = RA.metrics(RA.confusion(cases, 0.5)), lk = RA.metrics(RA.confusion(cases, thr.likely[label]));
      return { label, pos, sens: m.sensitivity, sensCI: m.sensCI, spec: m.specificity, specCI: m.specCI, auc: RA.auc(cases), likelySens: lk.sensitivity };
    });
    const sideRows = loc.filter((r) => r.finding !== "Cardiomegaly" && (r.box_centre_x < 0.45 || r.box_centre_x > 0.55));
    const dec = sideRows.filter((r) => r.heat_left_share >= thr.side_share || r.heat_left_share <= 1 - thr.side_share);
    const ok = dec.filter((r) => (r.heat_left_share >= thr.side_share) === (r.box_centre_x < 0.5)).length;
    const zr = loc.filter((r) => r.finding !== "Cardiomegaly"), zd = zr.filter((r) => r.zone_share >= thr.zone_share);
    const zok = zd.filter((r) => r.zone === (r.box_centre_y < 1 / 3 ? 0 : r.box_centre_y < 2 / 3 ? 1 : 2)).length;
    const crit = thr.critical, need = thr.abstain.critical_uncertain_count;
    const abst = (r) => crit.filter((k) => Number(r[k]) >= 0.5 && Number(r[k]) < thr.likely[k]).length >= need;
    const nrm = rows.filter((r) => r.labels === "No Finding"), abn = rows.filter((r) => r.labels !== "No Finding");
    return { n: rows.length, patients: new Set(rows.map((r) => r.patient)).size, rows: out,
      side: { n: sideRows.length, decided: dec.length / sideRows.length, acc: dec.length ? ok / dec.length : null, ci: dec.length ? RA.wilson(ok, dec.length) : null },
      zone: { decided: zd.length / zr.length, acc: zd.length ? zok / zd.length : null },
      abstainNormal: nrm.filter(abst).length / nrm.length, abstainAbnormal: abn.filter(abst).length / abn.length };
  }
  async function toR3(label) {
    const csv = await (await fetch("data/imaging/nih_test_scores.csv")).text();
    const lines = csv.trim().split(/\r?\n/), cols = lines[0].split(",");
    const rows = lines.slice(1).map((l) => { const v = l.split(","), o = {}; cols.forEach((c, i) => (o[c] = v[i])); return o; }).filter((r) => r.in_test === "1" && Number(r.patient) % 2 === 1);
    const band = (a) => (a < 40 ? "18-39" : a < 60 ? "40-59" : a < 75 ? "60-74" : "75+");
    const text = ["case_id,site,scanner,sex,age_band,ai_score,truth"].concat(rows.map((r) => [r.image, "NIH " + r.view, r.view === "AP" ? "AP (often portable)" : "PA", r.sex, band(Number(r.age)), r[label], r.labels.split("|").includes(label) ? 1 : 0].join(","))).join("\n");
    ctx.state.rad.casesText = text; ctx.state.rad.casesLabel = `image AI on NIH test images: ${M.DISPLAY[label] || label} (${rows.length} images)`;
    ctx.state.rad.acc = null;
    Core.open("accuracy");
    if (global.TSApp && global.TSApp.runAccuracy) global.TSApp.runAccuracy();
  }

  /* ---------- R5: discrepancy and automation-bias log ---------- */
  function addR5(e) {
    const st = S();
    const entry = Object.assign({ id: "D" + (st.r5.length + 1), time: new Date().toISOString(), case: st.cur ? st.cur.name : "", severity: "not classified", harm: "", cause: "", reviewer: "", action: "", status: "open" }, e);
    st.r5.push(entry);
    log("Discrepancy log entry", `${entry.id} ${entry.kind}: ${entry.detail}`);
    return entry;
  }
  function automation() {
    const c = S().counts, signed = c.unchanged + c.edited + c.rejected;
    const ur = signed ? c.unchanged / signed : null;
    return { signed, unchangedRate: ur, abstainRate: c.analysed ? c.abstained / c.analysed : null, warning: signed >= 10 && ur > 0.9 };
  }
  function renderDiscrepancy(p) {
    const st = S(), c = st.counts, a = automation();
    const tile = (n, t) => `<div style="display:inline-block;min-width:120px;margin:4px;padding:8px 10px;border:1px solid #cfd8e3;border-radius:8px;text-align:center"><div style="font-size:1.4em;font-weight:700">${n}</div><div class="hint">${esc(t)}</div></div>`;
    const card = h("div", { class: "card", "data-nocount": "1" }, h("h2", {}, "R5. Discrepancy and automation-bias log"),
      h("p", { class: "hint" }, "Every abstention, every edited or rejected AI draft and every disagreement with the AI about a critical finding creates an entry. Classify how serious it is, the possible harm and the likely cause, assign a reviewer and an action, and close it when done. Corrections are recorded for review; they never retrain the model automatically. Very high rates of unchanged acceptance are a warning sign of automation bias (people trusting the AI too readily)."),
      h("div", { html: tile(c.analysed, "images analysed") + tile(c.refused, "refused at the gate") + tile(c.abstained, "abstained") + tile(a.signed, "drafts signed or rejected") + tile(c.unchanged, "accepted unchanged") + tile(c.edited, "edited") + tile(c.rejected, "rejected") }),
      h("div", { class: "result " + (a.warning ? "red" : "green"), html: a.signed ? `<p>${a.warning ? pill("red", "Automation-bias warning") : pill("green", "No automation-bias signal")} ${pct(a.unchangedRate)} of signed drafts were accepted unchanged (warning above 90% over 10 or more drafts). Abstention rate ${pct(a.abstainRate)}.</p>` : "<p>No drafts signed yet. Use tile I to analyse an image and sign a draft.</p>" }));
    const sevs = ["not classified", "minor", "significant", "potentially serious"], causes = ["", "AI error", "image quality", "outside the model's population", "reporting error", "communication", "other"];
    const sel = (opts, v, onch) => { const s = h("select", { onchange: onch }, ...opts.map((o) => h("option", { value: o }, o || "(choose)"))); s.value = v; return s; };
    const table = h("table", { class: "data" }, h("tr", {}, ...["#", "When", "Kind", "Detail", "Seriousness", "Possible harm", "Likely cause", "Reviewer", "Action", "Status"].map((t) => h("th", {}, t))));
    st.r5.slice().reverse().forEach((e) => {
      const inp = (k, ph) => h("input", { value: e[k], placeholder: ph || "", style: "width:100%", onchange: (ev) => { e[k] = ev.target.value; } });
      table.append(h("tr", {}, h("td", {}, e.id), h("td", {}, e.time.replace("T", " ").slice(0, 16)), h("td", {}, e.kind), h("td", {}, e.detail),
        h("td", {}, sel(sevs, e.severity, (ev) => { e.severity = ev.target.value; })), h("td", {}, inp("harm", "e.g. delayed treatment")),
        h("td", {}, sel(causes, e.cause, (ev) => { e.cause = ev.target.value; })), h("td", {}, inp("reviewer", "name")), h("td", {}, inp("action", "e.g. peer review")),
        h("td", {}, sel(["open", "closed"], e.status, (ev) => { e.status = ev.target.value; if (e.status === "closed") log("Discrepancy closed", `${e.id} ${e.kind}: ${e.severity}; cause ${e.cause || "-"}; reviewer ${e.reviewer || "-"}; action ${e.action || "-"}`); }))));
    });
    card.append(st.r5.length ? h("div", { style: "overflow-x:auto" }, table) : h("p", {}, "No entries yet."));
    card.append(h("div", { class: "row" }, h("button", { class: "btn3d small light", type: "button", onclick: () => { const blob = new Blob([JSON.stringify({ app: "RadSentinel", exported: new Date().toISOString(), counts: st.counts, automation: automation(), entries: st.r5 }, null, 2)], { type: "application/json" }); const x = h("a", { href: URL.createObjectURL(blob), download: "RadSentinel_discrepancy_log.json" }); document.body.append(x); x.click(); x.remove(); log("Discrepancy log exported", `${st.r5.length} entries`); } }, "Download the log (JSON)")));
    p.append(card);
  }

  /** Risks and actions from the image stages, for the risk register and action plan (tiles 7 and 10). */
  function findingsForOrchestrator() {
    const st = ctx.state.img; const risks = [], actions = [];
    if (!st) return { risks, actions };
    const a = automation();
    if (a.warning) { risks.push({ id: "R11a", hazard: `Automation bias: ${pct(a.unchangedRate)} of AI drafts accepted unchanged`, sev: 4, likely: 4, action: "Audit a sample of unchanged drafts; remind readers to check every statement", source: "Discrepancy log" }); actions.push({ text: "Audit unchanged AI drafts for automation bias", pts: 8, who: "Discrepancy log" }); }
    const open = st.r5.filter((e) => e.status === "open" && e.kind !== "Abstention");
    if (open.length) actions.push({ text: `Review and close the ${open.length} open discrepancy log entr${open.length > 1 ? "ies" : "y"} (tile R5)`, pts: open.some((e) => e.severity !== "minor") ? 7 : 3, who: "Discrepancy log" });
    if (st.r5.some((e) => e.kind === "AI missed a critical finding")) actions.push({ text: "Report the AI's missed critical finding to the AI lead and add it to the monthly accuracy review", pts: 9, who: "Discrepancy log" });
    return { risks, actions };
  }

  // _analyse is used by tools/browser_checks.py to measure refusal and abstention rates with the real pipeline
  const api = { bind: (c) => { ctx = c; }, renderImage, renderDiscrepancy, findingsForOrchestrator, imageAccuracy, DEMOS,
    _canonPixels: async (bytes, name) => { const d = await decodeToGray(bytes, name); if (!d.canonPx) throw new Error("no pixels"); return d.canonPx; },
    _analyse: async (bytes, name) => { await ensureModel(null); const c = await analyseFile(bytes, name); return { refused: !!c.refused, abstain: !!(c.decision && c.decision.abstain), quality: c.quality.filter((q) => q.status !== "pass").map((q) => q.id + " " + q.status), reasons: c.decision ? c.decision.reasons : [] }; } };
  global.RadImagingUI = api;
})(typeof window !== "undefined" ? window : globalThis);
