/* imaging_model.js - stage I2 of RadSentinel v2.0: pattern recognition and localisation.
 *
 *   load(base, onProgress)   downloads the versioned artefacts, checks every SHA-256 hash against data/imaging/versions.json
 *                            (a changed or corrupted model is refused), then starts ONNX Runtime Web (in this browser only)
 *   infer(input)             runs the model on a prepared 224x224 image -> scores, fingerprint and feature map
 *   findings(out, art)       the 18 outputs as findings: score, band, family, side and lung zone with confidences
 *   band(label, p, thr)      likely | uncertain | not identified (never "absent": a low score is not proof of absence)
 *   cam(i, fmap, weights)    7x7 class activation map (where the model looked) - an attention cue, not evidence
 *   sideZone(cam, thr)       side and zone from the hottest 10% of cells (same method as tools/export_onnx.py side_zone)
 *
 * Image convention: on a frontal X-ray the patient's RIGHT is on the LEFT of the image.
 * Works in the browser (window.RadImagingModel); the pure functions also run in Node for tests.
 */
(function (global) {
  "use strict";

  // Plain-English names (British spelling) and the anatomical families of Table 2 of the design.
  const DISPLAY = {
    Atelectasis: "Atelectasis (partial lung collapse)", Consolidation: "Consolidation", Infiltration: "Infiltration (patchy shadowing)",
    Pneumothorax: "Pneumothorax", Edema: "Pulmonary oedema", Emphysema: "Emphysema", Fibrosis: "Fibrosis (scarring)",
    Effusion: "Pleural effusion", Pneumonia: "Pneumonia", Pleural_Thickening: "Pleural thickening", Cardiomegaly: "Cardiomegaly (enlarged heart)",
    Nodule: "Lung nodule", Mass: "Lung mass", Hernia: "Hiatus hernia", "Lung Lesion": "Focal lung lesion", Fracture: "Rib or bone fracture",
    "Lung Opacity": "Lung opacity", "Enlarged Cardiomediastinum": "Widened mediastinum",
  };
  // Words used in the draft report (chosen so the R1 report check recognises them).
  const REPORT_WORD = {
    Atelectasis: "atelectasis", Consolidation: "consolidation", Infiltration: "patchy shadowing", Pneumothorax: "pneumothorax", Edema: "pulmonary oedema",
    Emphysema: "emphysema", Fibrosis: "fibrosis", Effusion: "pleural effusion", Pneumonia: "pneumonia", Pleural_Thickening: "pleural thickening",
    Cardiomegaly: "cardiomegaly", Nodule: "lung nodule", Mass: "lung mass", Hernia: "hiatus hernia", "Lung Lesion": "focal lung lesion",
    Fracture: "rib fracture", "Lung Opacity": "lung opacity", "Enlarged Cardiomediastinum": "widened mediastinum",
  };
  const FAMILY = {
    Effusion: "Pleural", Pneumothorax: "Pleural", Pleural_Thickening: "Pleural",
    Consolidation: "Lung tissue", Pneumonia: "Lung tissue", "Lung Opacity": "Lung tissue", Infiltration: "Lung tissue", Atelectasis: "Lung tissue", Edema: "Lung tissue", Emphysema: "Lung tissue", Fibrosis: "Lung tissue",
    Nodule: "Focal lesion", Mass: "Focal lesion", "Lung Lesion": "Focal lesion",
    Cardiomegaly: "Heart and mediastinum", "Enlarged Cardiomediastinum": "Heart and mediastinum",
    Fracture: "Bone and other", Hernia: "Bone and other",
  };
  // Findings with no side (in the middle of the chest).
  const MIDLINE = new Set(["Cardiomegaly", "Enlarged Cardiomediastinum", "Hernia"]);
  const ZONES = ["upper", "middle", "lower"];

  /** likely | uncertain | not_identified, from the per-finding thresholds (data/imaging/thresholds.json). */
  function band(label, p, thr) {
    const hi = (thr.likely && thr.likely[label]) || 0.6, lo = thr.operating_point != null ? thr.operating_point : 0.5;
    return p >= hi ? "likely" : p >= lo ? "uncertain" : "not_identified";
  }

  /** 7x7 class activation map for output i: classifier weights . feature map. fmap is 1024x49 (row-major). */
  function cam(i, fmap, weights, dim) {
    dim = dim || 1024;
    const out = new Float32Array(49), w = weights.subarray(i * dim, (i + 1) * dim);
    for (let k = 0; k < dim; k++) { const wk = w[k]; if (!wk) continue; const off = k * 49; for (let c = 0; c < 49; c++) out[c] += wk * fmap[off + c]; }
    return out;
  }

  /**
   * Side and lung zone from a 7x7 heat map. The 5 hottest cells (10% of 49) vote: cells in columns 0-2 count for the
   * image's left (the patient's RIGHT), the middle column counts half. Below the side_share threshold the side is
   * "uncertain" (heat spread across both sides) rather than guessed. Zones are thirds of the image height.
   */
  function sideZone(c, thr) {
    thr = thr || {};
    const idx = Array.from(c.keys()).sort((a, b) => c[b] - c[a] || a - b).slice(0, 5);
    let left = 0; const zc = [0, 0, 0];
    idx.forEach((k) => { const r = Math.floor(k / 7), col = k % 7; left += col < 3 ? 1 : col === 3 ? 0.5 : 0; const y = r + 0.5; zc[y < 7 / 3 ? 0 : y < 14 / 3 ? 1 : 2]++; });
    const share = left / idx.length, s = thr.side_share || 0.65;
    const side = share >= s ? "right" : share <= 1 - s ? "left" : "uncertain";
    const z = zc.indexOf(Math.max(...zc)), zshare = zc[z] / idx.length;
    return { side, sideConf: Math.max(share, 1 - share), imageLeftShare: share, zone: zshare >= (thr.zone_share || 0.6) ? ZONES[z] : "uncertain", zoneConf: zshare, hot: idx };
  }

  /** Builds the findings list from a model output and the loaded artefacts (meta, thresholds, CAM weights). */
  function findings(out, art) {
    const L = art.meta.labels, thr = art.thresholds;
    return L.map((label, i) => {
      const p = out.prob[i], b = band(label, p, thr);
      const f = { label, i, name: DISPLAY[label] || label, word: REPORT_WORD[label] || label.toLowerCase(), family: FAMILY[label] || "Other", p, band: b,
        critical: (thr.critical || []).includes(label), midline: MIDLINE.has(label) };
      if (b !== "not_identified" && out.fmap && art.camWeights) {
        f.cam = cam(i, out.fmap, art.camWeights);
        const sz = sideZone(f.cam, thr);
        Object.assign(f, f.midline ? { side: "midline", zone: "n/a", sideConf: null, zoneConf: null } : sz);
      }
      return f;
    }).sort((a, b) => b.p - a.p);
  }

  /* ---------- browser loading and inference ---------- */
  const art = { ready: false };
  async function fetchBytes(url, onProgress, label) {
    const r = await fetch(url, { cache: "no-cache" });
    if (!r.ok) throw new Error(`Could not download ${label || url} (HTTP ${r.status}).`);
    const total = Number(r.headers.get("content-length")) || 0;
    if (!r.body || !r.body.getReader || !total) return new Uint8Array(await r.arrayBuffer());
    const reader = r.body.getReader(), parts = []; let got = 0;
    for (;;) { const { done, value } = await reader.read(); if (done) break; parts.push(value); got += value.length; if (onProgress) onProgress(label, got, total); }
    const u = new Uint8Array(got); let o = 0; parts.forEach((p) => { u.set(p, o); o += p.length; });
    return u;
  }
  const dec = (u8) => JSON.parse(new TextDecoder().decode(u8));

  /**
   * Downloads and checks every artefact. Each file's SHA-256 must match data/imaging/versions.json, otherwise loading
   * stops with an explanation (model integrity check, design section 5).
   */
  async function load(base, onProgress) {
    if (art.ready) return art;
    const I = global.RadImagingInput;
    base = base || "";
    const versions = dec(await fetchBytes(base + "data/imaging/versions.json", null, "version list"));
    const files = {};
    for (const [key, v] of Object.entries(versions.artefacts)) {
      for (const f of v.files) {
        const u8 = await fetchBytes(base + f.path, onProgress, f.label || f.path);
        const h = await I.sha256Bytes(u8);
        if (h !== f.sha256) {
          const e = new Error(`Integrity check failed for ${f.path} (${key} ${v.version}): its fingerprint does not match the released version. The image AI will not run. Expected ${f.sha256.slice(0, 12)}..., got ${h.slice(0, 12)}...`);
          e.integrity = true; e.file = f.path; throw e;
        }
        files[f.path] = u8;
      }
    }
    art.versions = versions;
    art.meta = dec(files["models/model_meta.json"]);
    art.thresholds = dec(files["data/imaging/thresholds.json"]);
    art.rules = dec(files["data/imaging/pattern_rules.json"]);
    art.templates = dec(files["data/imaging/report_templates.json"]);
    art.library = dec(files["data/imaging/reference/library.json"]);
    const eb = files["data/imaging/reference/embeddings.bin"];
    art.libEmb = new Float32Array(eb.buffer.slice(eb.byteOffset, eb.byteOffset + eb.byteLength));
    const cw = files["models/cam_weights.bin"];
    art.camWeights = new Float32Array(cw.buffer.slice(cw.byteOffset, cw.byteOffset + cw.byteLength));
    const ort = global.ort;
    if (!ort) throw new Error("ONNX Runtime Web did not load.");
    // full URL of the locally stored runtime files (a bare relative path is not accepted as a module location)
    ort.env.wasm.wasmPaths = new URL(base + "js/vendor/ort/", global.location ? global.location.href : "http://localhost/").href;
    ort.env.wasm.numThreads = 1; // single thread: works on every host without special headers
    if (onProgress) onProgress("Starting the image AI", 1, 1);
    art.session = await ort.InferenceSession.create(files["models/xrv-densenet121-all.onnx"], { executionProviders: ["wasm"] });
    art.versionLine = versionLine(versions);
    art.ready = true;
    return art;
  }

  /** One line with all five artefact versions, written to the audit trail with every result. */
  function versionLine(v) {
    return Object.entries(v.artefacts).map(([k, a]) => `${k} ${a.version} (${(a.files[0] || {}).sha256 ? a.files[0].sha256.slice(0, 8) : "-"})`).join("; ");
  }

  /** Runs the model on a prepared Float32Array(224*224). Returns { prob, raw, embed, fmap } as Float32Arrays. */
  async function infer(input) {
    if (!art.ready) throw new Error("The image AI is not loaded yet.");
    const ort = global.ort;
    const t = new ort.Tensor("float32", input, [1, 1, 224, 224]);
    const r = await art.session.run({ image: t });
    return { prob: Array.from(r.prob.data), raw: Array.from(r.raw.data), embed: new Float32Array(r.embed.data), fmap: new Float32Array(r.fmap.data) };
  }

  const api = { DISPLAY, REPORT_WORD, FAMILY, MIDLINE, ZONES, band, cam, sideZone, findings, load, infer, versionLine, art };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.RadImagingModel = api;
})(typeof window !== "undefined" ? window : globalThis);
