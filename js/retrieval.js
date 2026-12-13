/* retrieval.js - stages I4 (novelty) and I5 (similar cases and prior comparison) of RadSentinel v2.0.
 *
 *   prepareLibrary(emb, library)    square-root and normalise the reference fingerprints once
 *   distances(embed, lib)           novelty distance to every reference case: cosine distance between square-rooted
 *                                   fingerprints (same as fp_dist in tools/export_onnx.py)
 *   novelty(embed, lib)             mean distance to the 5 nearest cases; unfamiliar if above the library's 99th percentile
 *   normalDistance(embed, lib)      distance to the 5 nearest NORMAL cases, against the 95th percentile among normals
 *   similar(embed, lib, k)          the nearest cases with labels, source and licence; near-copies are excluded
 *   comparePrior(cur, prior, opts)  score-level comparison with an earlier image (not image alignment)
 *
 * Privacy: fingerprints stay in memory in this tab; they are never stored, logged or sent anywhere.
 * Works in the browser (window.RadRetrieval) and in Node for tests (module.exports).
 */
(function (global) {
  "use strict";
  const DUP = 0.002; // below this distance two images are treated as copies

  function sqrtNorm(v) {
    const o = new Float32Array(v.length); let s = 0;
    for (let i = 0; i < v.length; i++) { const x = Math.sqrt(Math.max(0, v[i])); o[i] = x; s += x * x; }
    s = Math.sqrt(s) || 1; for (let i = 0; i < v.length; i++) o[i] /= s;
    return o;
  }

  /** emb: Float32Array(count*dim); library: library.json. Precomputes everything the search needs. */
  function prepareLibrary(emb, library) {
    const dim = library.dim, n = library.count, R = new Float32Array(n * dim);
    for (let i = 0; i < n; i++) R.set(sqrtNorm(emb.subarray(i * dim, (i + 1) * dim)), i * dim);
    const lib = { dim, n, R, cases: library.cases, k: library.k || 5, threshold: library.novelty_threshold_p99, meta: library };
    // normal reference cases (NIH "No Finding") and the 95th percentile of their leave-one-patient-out distances
    lib.normalIdx = library.cases.map((c, i) => (c.finding === "No Finding" ? i : -1)).filter((i) => i >= 0);
    const loo = lib.normalIdx.map((i) => {
      const d = lib.normalIdx.filter((j) => library.cases[j].patient !== library.cases[i].patient).map((j) => dist(R, i * dim, R, j * dim, dim)).sort((a, b) => a - b);
      return mean(d.slice(0, lib.k));
    }).sort((a, b) => a - b);
    lib.normalThreshold = loo.length ? loo[Math.min(loo.length - 1, Math.floor(0.95 * loo.length))] : null;
    return lib;
  }
  const mean = (a) => (a.length ? a.reduce((s, x) => s + x, 0) / a.length : NaN);
  function dist(A, ao, B, bo, dim) { let s = 0; for (let k = 0; k < dim; k++) s += A[ao + k] * B[bo + k]; return 1 - s; }

  function distances(embed, lib) {
    const q = sqrtNorm(embed), out = new Float32Array(lib.n);
    for (let i = 0; i < lib.n; i++) out[i] = dist(q, 0, lib.R, i * lib.dim, lib.dim);
    return out;
  }

  /** Novelty score = mean distance to the k nearest reference cases (exact copies excluded). */
  function novelty(embed, lib, d) {
    d = d || distances(embed, lib);
    const s = Array.from(d).filter((x) => x > DUP).sort((a, b) => a - b).slice(0, lib.k);
    const score = mean(s);
    return { score, threshold: lib.threshold, unfamiliar: score > lib.threshold };
  }

  function normalDistance(embed, lib, d) {
    d = d || distances(embed, lib);
    const s = lib.normalIdx.map((i) => d[i]).filter((x) => x > DUP).sort((a, b) => a - b).slice(0, lib.k);
    return { score: mean(s), threshold: lib.normalThreshold };
  }

  /** The k most similar reference cases. Exact or near copies of the query (distance < 0.002) are excluded and counted. */
  function similar(embed, lib, k, d) {
    d = d || distances(embed, lib);
    const order = Array.from(d.keys()).sort((a, b) => d[a] - d[b]);
    const copies = order.filter((i) => d[i] <= DUP).length, res = [];
    const seenPatients = new Set();
    for (const i of order) {
      if (d[i] <= DUP) continue;
      const c = lib.cases[i];
      if (seenPatients.has(c.patient)) continue; // one image per patient, so the list is not five views of one person
      seenPatients.add(c.patient);
      res.push({ id: c.id, distance: d[i], similarity: Math.max(0, 1 - d[i]), finding: c.finding, view: c.view, licence: c.licence, source: c.source, doi: c.doi, collection: c.collection, thumb: c.thumb });
      if (res.length >= (k || 5)) break;
    }
    return { results: res, copiesExcluded: copies };
  }

  /**
   * Score-level prior comparison. cur/prior = { findings, quality, dicom, embed }.
   * Refuses (mismatch) when the views differ, the image quality is very different, or the two images look unlike each
   * other (possibly a different patient or projection). Otherwise each finding is new, resolved, increased, decreased or stable.
   */
  function comparePrior(cur, prior, opts) {
    // maxDistance 0.27 = 95th percentile of fingerprint distances between images of the SAME patient in the NIH test set.
    // Fingerprints cannot confirm identity (different patients overlap), so this only catches clearly different images.
    opts = Object.assign({ change: 0.1, maxDistance: 0.27 }, opts || {});
    const problems = [];
    const vc = cur.dicom && cur.dicom.view, vp = prior.dicom && prior.dicom.view;
    if (vc && vp && vc.toUpperCase() !== vp.toUpperCase()) problems.push(`Different views (${vp} before, ${vc} now): scores are not comparable.`);
    const wc = (cur.quality || []).filter((q) => q.status === "warn").length, wp = (prior.quality || []).filter((q) => q.status === "warn").length;
    if (Math.abs(wc - wp) >= 2) problems.push("The two images differ a lot in quality: scores are not comparable.");
    if (cur.stats && prior.stats && Math.abs(cur.stats.mean - prior.stats.mean) > 60) problems.push("The two images have very different brightness (exposure): scores are not comparable.");
    if (cur.embed && prior.embed) {
      const a = sqrtNorm(cur.embed), b = sqrtNorm(prior.embed), dd = dist(a, 0, b, 0, a.length);
      if (dd > opts.maxDistance) problems.push(`The earlier image looks quite different (fingerprint distance ${dd.toFixed(3)}): it may be a different patient, projection or kind of image. Check it is the right study.`);
    }
    if (problems.length) return { ok: false, problems, rows: [] };
    const P = Object.fromEntries(prior.findings.map((f) => [f.label, f]));
    const rows = cur.findings.map((f) => {
      const q = P[f.label]; if (!q) return null;
      const delta = f.p - q.p;
      let status = "stable";
      if (q.band !== "likely" && f.band === "likely") status = "new";
      else if (q.band === "likely" && f.band === "not_identified") status = "resolved";
      else if (delta >= opts.change) status = "increased";
      else if (delta <= -opts.change) status = "decreased";
      return { label: f.label, name: f.name, before: q.p, now: f.p, delta, status };
    }).filter(Boolean)
      // changes entirely below the operating point are noise for a score comparison: list only findings at or above it at either time
      .filter((r) => r.now >= 0.5 || r.before >= 0.5);
    return { ok: true, problems: [], rows, note: "Score comparison only: the images are not aligned, so this is not a true measurement of change." };
  }

  const api = { DUP, sqrtNorm, prepareLibrary, distances, novelty, normalDistance, similar, comparePrior };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.RadRetrieval = api;
})(typeof window !== "undefined" ? window : globalThis);
