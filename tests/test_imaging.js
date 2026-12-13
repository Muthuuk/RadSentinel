/* test_imaging.js - tests for the RadSentinel v2.0 image stages (run: node tests/test_imaging.js).
 * Covers Table 6 of the design where it can be tested without a browser: preparation identical to Python, SHA-256,
 * the quality gate, DICOM reading and header checks, bands, side and zone (identical to Python), every pattern rule and
 * its near misses, the abstention decision, novelty, similar cases, prior comparison, the draft report (no "no ..." from
 * low scores, every sentence linked to evidence, correct side, passes R1 with no problems of its own making), FHIR
 * export, and the five artefact fingerprints. The browser-only checks (model scores match Python within 0.01, a
 * changed model is refused, no image data leaves the browser) are in tools/browser_checks.py.
 */
const fs = require("fs"), path = require("path"), crypto = require("crypto"), assert = require("assert");
const ROOT = path.join(__dirname, "..");
const rd = (p) => fs.readFileSync(path.join(ROOT, p));
const J = (p) => JSON.parse(rd(p));
const I = require("../js/imaging_input.js"), M = require("../js/imaging_model.js"), P = require("../js/patterns.js");
const R = require("../js/retrieval.js"), W = require("../js/report_writer.js"), RA = require("../js/radiology.js");
const dicomParser = require("../js/vendor/dicom-parser/dicomParser.min.js");
const meta = J("models/model_meta.json"), thr = J("data/imaging/thresholds.json"), rules = J("data/imaging/pattern_rules.json"), tpl = J("data/imaging/report_templates.json");
let n = 0; const ok = (c, m) => { assert.ok(c, m); n++; };

/* ---------- preparation and hashing ---------- */
{
  const fx = J("tests/fixtures/prep_expected.json"), w = fx.w, h = fx.h, g = new Float64Array(w * h);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) g[y * w + x] = (x * 3 + y * 5) % 256;
  const out = I.prepare(g, w, h);
  ok(out.length === 224 * 224, "prepared image is 224x224");
  const sum = out.reduce((s, v) => s + v, 0);
  ok(Math.abs(sum - fx.sum) / Math.abs(fx.sum) < 1e-5, `preparation matches Python (sum ${sum} vs ${fx.sum})`);
  Object.entries(fx.samples).forEach(([i, v]) => ok(Math.abs(out[i] - v) < 1e-3, `pixel ${i} matches Python`));
  const rgba = new Uint8ClampedArray([10, 20, 30, 255, 100, 100, 100, 255]);
  const t = I.toGray(rgba, 2, 1); ok(t.gray[0] === 20 && t.gray[1] === 100, "grey = mean of R, G, B");
}
for (const len of [0, 1, 55, 56, 63, 64, 65, 1000, 70000]) {
  const b = crypto.randomBytes(len);
  ok(I.sha256BytesSync(new Uint8Array(b)) === crypto.createHash("sha256").update(b).digest("hex"), `SHA-256 of ${len} bytes`);
}

/* ---------- quality gate ---------- */
function synth(w, h, f) { const g = new Float64Array(w * h); for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) g[y * w + x] = f(x, y); return { gray: g, w, h, colour: 0 }; }
const chestLike = (x, y) => 60 + 120 * Math.abs(Math.sin(x / 40)) * (0.5 + 0.5 * Math.cos(y / 70)); // varied mid-grey
const st = (img, ctx) => Object.fromEntries(I.qualityChecks(img, ctx).map((q) => [q.id, q.status]));
ok(Object.values(st(synth(400, 400, chestLike))).every((s) => s === "pass"), "a normal-looking image passes every check");
ok(st(synth(200, 200, chestLike)).Q1 === "fail", "too small is refused");
ok(st(Object.assign(synth(400, 400, chestLike), { colour: 40 })).Q2 === "fail", "colour picture is refused");
ok(st(synth(400, 400, () => 128)).Q3 === "fail", "blank image is refused");
ok(st(synth(400, 400, (x, y) => (y % 40 < 8 && x > 40 && x < 360 ? 30 : 250))).Q4 === "fail", "document page is refused");
ok(st(synth(400, 400, (x, y) => chestLike(x, y) * 0.25)).Q5 === "warn", "very dark image gives an exposure warning");
ok(st(synth(400, 400, (x, y) => (x < 30 || x > 370 ? 0 : chestLike(x, y)))).Q7 === "warn", "black side borders give a warning");
ok(st(synth(400, 400, (x, y) => (x < 70 && y < 45 ? ((x % 9 < 2 && y % 7 < 4) ? 255 : 20) : chestLike(x, y)))).Q8 === "warn", "bright marks on a dark corner give a burned-in label warning");
ok(st(synth(400, 400, chestLike), { fileHash: "abc", seenHashes: new Set(["abc"]) }).Q9 === "info", "duplicate file is flagged");
const dc = (m) => Object.fromEntries(I.dicomChecks(Object.assign({ modality: "CR", bodyPart: "CHEST", view: "PA", age: 50, identifiers: [] }, m)).map((q) => [q.id, q.status]));
ok(dc({}).D1 === "pass" && dc({}).D3 === "pass" && dc({}).D4 === "pass", "a PA adult chest DICOM passes");
ok(dc({ view: "LL" }).D3 === "fail", "lateral DICOM is refused");
ok(dc({ age: 9 }).D4 === "fail", "child is refused");
ok(dc({ modality: "CT" }).D1 === "fail", "CT is refused");
ok(dc({ bodyPart: "KNEE" }).D2 === "fail", "non-chest body part is refused");
ok(dc({ view: "AP" }).D3 === "warn", "AP view gives a warning");
ok(dc({ identifiers: ["patient name"] }).D6 === "info", "identifiers are reported (masked), not used");
ok(I.parseAge("062Y") === 62 && I.parseAge("018M") === 1 && I.parseAge("") === null, "DICOM age parsing");

/* ---------- DICOM reading ---------- */
{
  const buf = rd("data/imaging/demo/rsna_cxr_pa.dcm");
  const r = I.readDicom(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), dicomParser);
  ok(r.meta.view === "PA" && r.meta.age === 62 && r.meta.modality === "CR" && r.meta.bodyPart === "CHEST", "view, age, modality and body part read from the file");
  ok(r.jpeg && r.jpeg.length > 1000 && r.jpeg[0] === 0xff && r.jpeg[1] === 0xd8, "baseline JPEG image extracted for the browser to decode");
  ok(r.meta.identifiers.includes("patient name") && !r.meta.invert, "identifiers detected; MONOCHROME2 not inverted");
  const b1 = rd("data/imaging/demo/rsna_cxr_pa_monochrome1.dcm");
  ok(I.readDicom(b1.buffer.slice(b1.byteOffset, b1.byteOffset + b1.byteLength), dicomParser).meta.invert, "MONOCHROME1 is flagged for inversion");
  let threw = false; try { I.readDicom(new Uint8Array(200).buffer, dicomParser); } catch (e) { threw = /valid DICOM/.test(e.message); }
  ok(threw, "a non-DICOM file gives a plain error");
  const g = I.windowTo8bit(new Float64Array([0, 50, 100]), { windowCentre: 50, windowWidth: 100, invert: false });
  ok(g[0] === 0 && g[1] === 127.5 && g[2] === 255, "DICOM windowing to 0-255");
}

/* ---------- bands, side and zone (identical to Python) ---------- */
ok(M.band("Effusion", 0.9, thr) === "likely" && M.band("Effusion", 0.6, thr) === "uncertain" && M.band("Effusion", 0.3, thr) === "not_identified", "bands");
const FX = J("tests/fixtures/model_outputs.json").cases;
FX.forEach((c) => c.cams.forEach((cam, i) => {
  const js = M.sideZone(Float32Array.from(cam), thr), py = c.side_zone_py[i];
  assert.ok(Math.abs(js.imageLeftShare - py.heat_left_share) < 1e-9 && M.ZONES.indexOf(js.zone === "uncertain" ? M.ZONES[py.zone] : js.zone) === py.zone, `side/zone matches Python for ${c.image} ${meta.labels[i]}`);
}));
n++;
{
  const cam = new Float32Array(49); [0, 1, 7, 8, 14].forEach((k) => (cam[k] = 5));
  const s = M.sideZone(cam, thr); ok(s.side === "right" && s.zone === "upper", "heat on the image's upper left = patient's right upper zone");
  const sp = new Float32Array(49); [0, 6, 21, 27, 48].forEach((k) => (sp[k] = 5));
  ok(M.sideZone(sp, thr).side === "uncertain", "heat spread across both sides = side uncertain (not guessed)");
}

/* ---------- findings from fixtures, patterns, abstention ---------- */
const findingsOf = (c) => meta.labels.map((label, i) => {
  const p = c.prob[i], band = M.band(label, p, thr);
  const f = { label, i, name: M.DISPLAY[label], word: M.REPORT_WORD[label], family: M.FAMILY[label], p, band, critical: thr.critical.includes(label), midline: M.MIDLINE.has(label) };
  if (band !== "not_identified") { f.cam = Float32Array.from(c.cams[i]); Object.assign(f, f.midline ? { side: "midline", zone: "n/a" } : M.sideZone(f.cam, thr)); }
  return f;
}).sort((a, b) => b.p - a.p);
const F = (spec) => meta.labels.map((label, i) => {
  const s = spec[label] || {}; const p = s.p != null ? s.p : 0.1;
  return { label, i, name: M.DISPLAY[label], word: M.REPORT_WORD[label], family: M.FAMILY[label], p, band: M.band(label, p, thr), critical: thr.critical.includes(label), midline: M.MIDLINE.has(label), side: s.side || (M.MIDLINE.has(label) ? "midline" : "uncertain"), zone: s.zone || "uncertain" };
});
const ids = (fs, ctx) => P.evaluate(fs, rules, ctx).patterns.map((x) => x.id);
ok(ids(F({ Cardiomegaly: { p: 0.9 }, Effusion: { p: 0.9 } })).includes("P1"), "P1 heart-failure-type fires");
ok(!ids(F({ Cardiomegaly: { p: 0.9 }, Effusion: { p: 0.52 } })).includes("P1"), "P1 does not fire when the effusion is only uncertain");
ok(ids(F({ Consolidation: { p: 0.9, side: "left" }, Effusion: { p: 0.9, side: "left" } })).includes("P2"), "P2 infection-type fires");
ok(P.evaluate(F({ Consolidation: { p: 0.9, side: "left" }, Effusion: { p: 0.9, side: "left" } }), rules).patterns.find((x) => x.id === "P2").relation.includes("same side"), "P2 reports the effusion on the same side");
ok(ids(F({ Mass: { p: 0.9, side: "right" }, Atelectasis: { p: 0.9, side: "right" } })).includes("P3"), "P3 obstructing lesion fires on the same side");
{ const e = P.evaluate(F({ Mass: { p: 0.9, side: "right" }, Atelectasis: { p: 0.9, side: "left" } }), rules); ok(!e.patterns.some((x) => x.id === "P3") && e.nearMisses.length === 1, "P3 near miss: different sides do not fire"); }
ok(ids(F({ Mass: { p: 0.9 }, Effusion: { p: 0.9 } })).includes("P4"), "P4 malignancy-type fires");
ok(ids(F({ Fracture: { p: 0.9, side: "left" }, Pneumothorax: { p: 0.9, side: "left" } })).includes("P5"), "P5 trauma fires on the same side");
ok(!ids(F({ Fracture: { p: 0.9, side: "left" }, Pneumothorax: { p: 0.9, side: "right" } })).includes("P5"), "P5 near miss: different sides do not fire");
ok(ids(F({ Emphysema: { p: 0.9 }, Fibrosis: { p: 0.9 } })).includes("P6"), "P6 chronic lung disease fires");
ok(!ids(F({ Emphysema: { p: 0.9 } })).includes("P6"), "P6 near miss: emphysema alone does not fire");
{
  const u = P.evaluate(F({ Nodule: { p: 0.9 }, Hernia: { p: 0.9 }, Pleural_Thickening: { p: 0.9 } }), rules).unexpected.map((x) => x.id);
  ok(u.includes("P7"), "P7 unexplained combination fires (three likely findings, no pattern)");
  const air = P.evaluate(F({ Consolidation: { p: 0.9 }, Pneumonia: { p: 0.9 }, "Lung Opacity": { p: 0.95 }, Infiltration: { p: 0.9 } }), rules).unexpected.map((x) => x.id);
  ok(!air.includes("P7"), "airspace findings that fire together count once (no false P7)");
  ok(P.evaluate(F({}), rules, { normalDistance: { score: 0.3, threshold: 0.14 } }).unexpected.some((x) => x.id === "P8"), "P8 abnormal-but-unclassified fires");
  ok(!P.evaluate(F({}), rules, { normalDistance: { score: 0.05, threshold: 0.14 } }).unexpected.length, "P8 does not fire near normal cases");
}
const clean = { quality: [{ status: "pass", title: "x" }], novelty: { score: 0.05, threshold: 0.15 }, pattern: { unexpected: [] }, findings: F({}), thresholds: thr };
ok(!P.decide(clean).abstain, "clean case: no abstention");
ok(P.decide(Object.assign({}, clean, { quality: [{ status: "warn", title: "Exposure" }] })).abstain, "a quality warning leads to abstention");
ok(P.decide(Object.assign({}, clean, { novelty: { score: 0.2, threshold: 0.15 } })).abstain, "an unfamiliar image leads to abstention");
ok(P.decide(Object.assign({}, clean, { pattern: { unexpected: [{ name: "Unexplained combination", why: "" }] } })).abstain, "an unexpected pattern always leads to abstention");
ok(P.decide(Object.assign({}, clean, { findings: F({ Pneumothorax: { p: 0.52 }, Mass: { p: 0.6 } }) })).abstain, "two uncertain critical findings lead to abstention");
ok(!P.decide(Object.assign({}, clean, { findings: F({ Pneumothorax: { p: 0.52 } }) })).abstain, "one uncertain critical finding does not");

/* ---------- novelty, similar cases, prior comparison ---------- */
const libj = J("data/imaging/reference/library.json"), eb = rd("data/imaging/reference/embeddings.bin");
const emb = new Float32Array(eb.buffer.slice(eb.byteOffset, eb.byteOffset + eb.byteLength));
const lib = R.prepareLibrary(emb, libj);
ok(lib.n === libj.count && lib.n * lib.dim === emb.length, "reference library loads");
ok(libj.cases.every((c) => c.licence && c.collection && c.finding), "every reference case has a licence, a source collection and a label");
ok(lib.normalIdx.length > 50 && lib.normalThreshold > 0, "normal reference subset and its threshold");
{
  const q = emb.subarray(0, lib.dim);
  const s = R.similar(q, lib, 5);
  ok(s.copiesExcluded >= 1 && s.results.every((r) => r.id !== libj.cases[0].id), "the query's own copy is never returned as a similar case");
  ok(new Set(s.results.map((r) => libj.cases.find((c) => c.id === r.id).patient)).size === s.results.length, "one similar case per patient");
  ok(s.results.every((r) => r.licence && r.collection), "every similar case shows its licence and source");
  const nv = R.novelty(q, lib); ok(nv.score > 0 && nv.score <= libj.novelty_loo_max + 1e-6, "novelty of a library case is within the library range");
  const noise = new Float32Array(lib.dim).map((_, i) => (i % 7 === 0 ? 5 : 0));
  ok(R.novelty(noise, lib).unfamiliar, "a strange fingerprint is unfamiliar");
}
{
  const a = findingsOf(FX[0]), b = findingsOf(FX[1]);
  const view = R.comparePrior({ findings: a, quality: [], dicom: { view: "PA" } }, { findings: b, quality: [], dicom: { view: "AP" } });
  ok(!view.ok && /Different views/.test(view.problems[0]), "mismatched views are reported instead of a comparison");
  const qual = R.comparePrior({ findings: a, quality: [{ status: "warn" }, { status: "warn" }] }, { findings: b, quality: [] });
  ok(!qual.ok, "very different image quality is reported instead of a comparison");
  const before = F({ Effusion: { p: 0.1 } }), now = F({ Effusion: { p: 0.9 } });
  const cmp = R.comparePrior({ findings: now, quality: [] }, { findings: before, quality: [] });
  ok(cmp.ok && cmp.rows.find((r) => r.label === "Effusion").status === "new", "a new finding is reported as new");
  ok(R.comparePrior({ findings: before, quality: [] }, { findings: now, quality: [] }).rows.find((r) => r.label === "Effusion").status === "resolved", "a resolved finding is reported as resolved");
}

/* ---------- the draft report ---------- */
const NO_RE = new RegExp(`\\bno (?:${Object.values(M.REPORT_WORD).join("|")})`, "i");
let drafts = 0;
FX.forEach((c) => {
  const fs = findingsOf(c), pat = P.evaluate(fs, rules);
  const d = W.draft({ findings: fs, pattern: pat, view: "PA" }, tpl), text = W.toText(d);
  ok(!NO_RE.test(text), `${c.image}: no "no <finding>" statements from low scores`);
  const all = [...d.sections.findings, ...d.sections.impression, ...d.sections.recommendations];
  ok(all.every((s) => d.sentences[s.id]), `${c.image}: every sentence is linked to evidence`);
  all.forEach((s) => { const ev = d.sentences[s.id]; if (ev.kind === "finding" && ev.band !== "not_identified" && (ev.side === "right" || ev.side === "left")) assert.ok(s.text.includes(ev.side), `${c.image}: side stated correctly`); });
  ok(d.sections.findings.some((s) => /not identified by the AI/.test(s.text)), `${c.image}: critical findings below the operating point say "not identified by the AI"`);
  ok(text.startsWith(tpl.banner), `${c.image}: marked AI DRAFT - NOT FOR RELEASE`);
  const chk = RA.checkReport(text, { exam: "chest x-ray", aiDraft: true });
  const own = chk.issues.filter((i) => i.rule !== "U1" && i.rule !== "K1");
  ok(own.length === 0, `${c.image}: the draft passes R1 with no problems of its own making (${own.map((i) => i.rule + " " + i.title).join("; ")})`);
  drafts++;
});
ok(drafts >= 20, "drafts checked on 20+ real model outputs");
ok(W.criticalsToConfirm(F({})).map((x) => x.label).sort().join() === thr.critical.slice().sort().join(), "every critical finding must be confirmed");
ok(W.diff({ findings: "a", impression: "b", recommendations: "c" }, { findings: "a ", impression: "B", recommendations: "c" }).changed.join() === "impression", "edits are detected field by field");
{
  const fh = W.toFHIR({ text: "IMPRESSION: test", conclusion: "test", radiologist: "Dr Example", time: "2026-12-13T00:00:00Z", versions: "v", imageHash: "h" });
  ok(fh.resourceType === "DiagnosticReport" && fh.code.coding[0].code === "36554-4" && !JSON.stringify(fh).match(/patient name|birth/i), "FHIR-shaped report with no patient identifiers");
  ok(Buffer.from(fh.presentedForm[0].data, "base64").toString() === "IMPRESSION: test", "signed text embedded in the FHIR-shaped report");
}

/* ---------- artefact versions and integrity ---------- */
const V = J("data/imaging/versions.json");
ok(["model", "preparation", "thresholds", "reference", "templates"].every((k) => V.artefacts[k] && V.artefacts[k].version), "all five artefacts are versioned");
Object.values(V.artefacts).forEach((a) => a.files.forEach((f) => assert.strictEqual(crypto.createHash("sha256").update(rd(f.path)).digest("hex"), f.sha256, `fingerprint of ${f.path} matches versions.json (re-run tools/make_versions.py after a deliberate change)`)));
n++;
ok(M.versionLine(V).split(";").length === 5, "the version line written to the audit trail names all five artefacts");
ok(thr.version && rules.version && tpl.version && libj.version, "thresholds, rules, templates and library carry their own versions");
const sbom = J("sbom.json"); ok(sbom.bomFormat === "CycloneDX" && sbom.components.length >= 5, "software bill of materials present");

console.log(`RadSentinel: all ${n} image-stage tests passed`);
