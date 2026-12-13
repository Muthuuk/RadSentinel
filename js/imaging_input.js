/* imaging_input.js - stage I1 of RadSentinel v2.0: reading an image and the automatic quality gate.
 *
 *   readDicom(arrayBuffer)      reads a basic DICOM file (uncompressed, or baseline JPEG) and its header fields
 *   toGray(rgba, w, h)          RGBA pixels -> grey 0..255 (mean of R, G, B) and a colour measure
 *   prepare(gray, w, h)         the model's input: centre square crop, area-average resize to 224x224, -1024..1024
 *                               (copied exactly from tools/export_onnx.py so the browser and Python agree)
 *   qualityChecks(img, ctx)     the automatic checks; each returns pass | warn | fail with a plain reason
 *   dicomChecks(meta)           checks that use the DICOM header (modality, body part, view, age)
 *   sha256Bytes(bytes)          SHA-256 of a file (for the audit trail and duplicate check; never the image itself)
 *
 * Privacy: the image and its pixels stay in this browser tab. Identifying DICOM fields (name, ID, dates of birth) are
 * only checked for presence, shown masked, and never stored or logged.
 * Works in the browser (window.RadImagingInput) and in Node for tests (module.exports).
 */
(function (global) {
  "use strict";
  const PREP_VERSION = "prep-1.0";
  const SIZE = 224;

  /* ---------- grey levels and the model's input ---------- */

  /** RGBA bytes -> grey (Float64Array, 0..255) plus "colourfulness" (mean channel difference; ~0 for a real X-ray). */
  function toGray(rgba, w, h) {
    const n = w * h, g = new Float64Array(n);
    let col = 0;
    for (let i = 0, j = 0; i < n; i++, j += 4) {
      const r = rgba[j], gg = rgba[j + 1], b = rgba[j + 2];
      g[i] = (r + gg + b) / 3;
      col += Math.abs(r - gg) + Math.abs(gg - b);
    }
    return { gray: g, w, h, colour: col / n / 2 };
  }

  /** Area-average weights for one axis (same as _axis_weights in tools/export_onnx.py). Returns, for each output
   *  pixel, the first input index and its list of weights. */
  function axisWeights(nIn, nOut) {
    const s = nIn / nOut, out = [];
    for (let i = 0; i < nOut; i++) {
      const a = i * s, b = (i + 1) * s, j0 = Math.floor(a), j1 = Math.min(Math.ceil(b), nIn);
      const w = []; let sum = 0;
      for (let j = j0; j < j1; j++) { const v = Math.max(0, Math.min(b, j + 1) - Math.max(a, j)); w.push(v); sum += v; }
      out.push({ j0, w: w.map((v) => v / sum) });
    }
    return out;
  }

  /** Grey image -> Float32Array(224*224) in TorchXRayVision's -1024..1024 range. */
  function prepare(gray, w, h, size) {
    size = size || SIZE;
    const side = Math.min(w, h), y0 = Math.floor((h - side) / 2), x0 = Math.floor((w - side) / 2);
    const W = axisWeights(side, size);
    // resize rows first (along x), then columns (along y)
    const tmp = new Float64Array(side * size);
    for (let y = 0; y < side; y++) {
      const row = (y + y0) * w + x0;
      for (let i = 0; i < size; i++) { const { j0, w: ws } = W[i]; let v = 0; for (let k = 0; k < ws.length; k++) v += ws[k] * gray[row + j0 + k]; tmp[y * size + i] = v; }
    }
    const out = new Float32Array(size * size);
    for (let i = 0; i < size; i++) {
      const { j0, w: ws } = W[i];
      for (let x = 0; x < size; x++) { let v = 0; for (let k = 0; k < ws.length; k++) v += ws[k] * tmp[(j0 + k) * size + x]; out[i * size + x] = (v / 255) * 2048 - 1024; }
    }
    return out;
  }

  /** Simple geometric transforms of a grey image, used by the orientation check (the model is asked whether a
   *  rotated or inverted copy looks MORE like a chest X-ray than the original). */
  function transform(img, kind) {
    const { gray, w, h } = img;
    if (kind === "invert") return { gray: gray.map((v) => 255 - v), w, h };
    if (kind === "rot180") { const g = new Float64Array(w * h); for (let i = 0; i < w * h; i++) g[i] = gray[w * h - 1 - i]; return { gray: g, w, h }; }
    if (kind === "rot90" || kind === "rot270") {
      const g = new Float64Array(w * h); // new width = h, new height = w
      for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
        const v = gray[y * w + x];
        if (kind === "rot90") g[x * h + (h - 1 - y)] = v; else g[(w - 1 - x) * h + y] = v;
      }
      return { gray: g, w: h, h: w };
    }
    return img;
  }

  /* ---------- the automatic quality gate ---------- */

  const mean = (a) => { let s = 0; for (let i = 0; i < a.length; i++) s += a[i]; return s / a.length; };
  function stats(gray) {
    let s = 0, s2 = 0, lo = 0, hi = 0, white = 0;
    for (let i = 0; i < gray.length; i++) { const v = gray[i]; s += v; s2 += v * v; if (v <= 2) lo++; if (v >= 253) hi++; if (v >= 240) white++; }
    const n = gray.length, m = s / n;
    return { mean: m, sd: Math.sqrt(Math.max(0, s2 / n - m * m)), black: lo / n, clipWhite: hi / n, white: white / n };
  }
  /** Mean grey of a rectangle. */
  function boxMean(img, x0, y0, x1, y1) {
    let s = 0, n = 0;
    for (let y = y0; y < y1; y++) for (let x = x0; x < x1; x++) { s += img.gray[y * img.w + x]; n++; }
    return n ? s / n : 0;
  }
  /** Burned-in labels: small, very bright marks on a dark corner (text, side markers, hospital labels). */
  function cornerMarks(img) {
    const { gray, w, h } = img, bw = Math.floor(w * 0.18), bh = Math.floor(h * 0.12), hits = [];
    const corners = { "top left": [0, 0], "top right": [w - bw, 0], "bottom left": [0, h - bh], "bottom right": [w - bw, h - bh] };
    Object.entries(corners).forEach(([name, [x0, y0]]) => {
      let bright = 0, sum = 0, n = 0;
      for (let y = y0; y < y0 + bh; y++) for (let x = x0; x < x0 + bw; x++) { const v = gray[y * w + x]; sum += v; n++; if (v >= 245) bright++; }
      const frac = bright / n, m = sum / n;
      if (m < 110 && frac > 0.002 && frac < 0.15) hits.push(name);
    });
    return hits;
  }

  /**
   * Automatic checks on a decoded image. img = { gray, w, h, colour }, ctx = { fileHash, seenHashes:Set, dicom }.
   * Returns [{ id, status: "pass"|"info"|"warn"|"fail", title, detail }]. A fail stops the analysis; a warning travels with the
   * case and counts towards abstention at I4.
   */
  function qualityChecks(img, ctx) {
    ctx = ctx || {};
    const out = [], add = (id, status, title, detail) => out.push({ id, status, title, detail });
    const st = stats(img.gray), side = Math.min(img.w, img.h);
    add("Q1", side < 256 ? "fail" : "pass", "Image size", side < 256 ? `Only ${img.w} x ${img.h} pixels: too small to analyse safely (at least 256 on the short side).` : `${img.w} x ${img.h} pixels.`);
    add("Q2", img.colour > 12 ? "fail" : "pass", "Grey-scale image", img.colour > 12 ? "This looks like a colour photo, screenshot or document, not an X-ray." : "No colour found, as expected for an X-ray.");
    add("Q3", st.sd < 12 ? "fail" : "pass", "Contrast", st.sd < 12 ? "The image is almost blank (very little variation in grey levels)." : `Contrast spread ${st.sd.toFixed(0)} grey levels.`);
    add("Q4", st.white > 0.5 ? "fail" : "pass", "Document check", st.white > 0.5 ? "More than half the image is white: this looks like a document or a scanned page." : "Not a white page.");
    const tooDark = st.mean < 45, washed = st.mean > 200;
    add("Q5", tooDark || washed ? "warn" : "pass", "Exposure", tooDark ? `Very dark image (average grey ${st.mean.toFixed(0)} of 255): possibly under-exposed or wrongly windowed.` : washed ? `Very bright image (average grey ${st.mean.toFixed(0)} of 255): possibly over-exposed or washed out.` : `Average grey ${st.mean.toFixed(0)} of 255.`);
    const clipped = st.clipWhite > 0.05 || st.black > 0.4;
    add("Q6", clipped ? "warn" : "pass", "Clipping", clipped ? `${Math.round(st.clipWhite * 100)}% of pixels are pure white and ${Math.round(st.black * 100)}% pure black: detail may be lost.` : "No heavy clipping at the black or white end.");
    const bw = Math.max(2, Math.floor(img.w * 0.04)), bh = Math.max(2, Math.floor(img.h * 0.04));
    const borders = { top: boxMean(img, 0, 0, img.w, bh), bottom: boxMean(img, 0, img.h - bh, img.w, img.h), left: boxMean(img, 0, 0, bw, img.h), right: boxMean(img, img.w - bw, 0, img.w, img.h) };
    const dark = Object.entries(borders).filter(([, v]) => v < 8).map(([k]) => k);
    add("Q7", dark.length >= 2 ? "warn" : "pass", "Borders", dark.length >= 2 ? `Black borders on the ${dark.join(" and ")}: the image may be cropped or tightly collimated, so part of the chest could be missing.` : "No large black borders.");
    const marks = cornerMarks(img);
    add("Q8", marks.length ? "warn" : "pass", "Burned-in labels", marks.length ? `Bright text-like marks in the ${marks.join(", ")} corner(s): possible burned-in labels. Check that no patient details are visible, and that markers are not mistaken for findings.` : "No text-like marks in the corners.");
    const dup = ctx.fileHash && ctx.seenHashes && ctx.seenHashes.has(ctx.fileHash);
    add("Q9", dup ? "info" : "pass", "Duplicate", dup ? "This exact file has already been analysed in this session (shown for information; it does not stop the analysis)." : "Not seen before in this session.");
    return out;
  }

  /** Checks from the DICOM header. Returns the same shape as qualityChecks. */
  function dicomChecks(meta) {
    const out = [], add = (id, status, title, detail) => out.push({ id, status, title, detail });
    if (!meta) return out;
    const mod = (meta.modality || "").toUpperCase();
    add("D1", mod && !["CR", "DX", "DR"].includes(mod) ? "fail" : mod ? "pass" : "warn", "Modality", mod ? (["CR", "DX", "DR"].includes(mod) ? `Plain X-ray (${mod}).` : `Modality ${mod} is not a plain X-ray: only chest radiographs are supported.`) : "Modality not recorded in the file.");
    const bp = (meta.bodyPart || "").toUpperCase();
    add("D2", bp && !/CHEST|THORAX|LUNG/.test(bp) ? "fail" : bp ? "pass" : "warn", "Body part", bp ? (/CHEST|THORAX|LUNG/.test(bp) ? `Body part: ${bp}.` : `Body part ${bp}: only chest X-rays are supported.`) : "Body part not recorded in the file.");
    const v = (meta.view || "").toUpperCase();
    const lateral = /^(LL|RL|LAT|LATERAL|LLD|RLD)$/.test(v);
    add("D3", lateral ? "fail" : v === "AP" ? "warn" : v ? "pass" : "warn", "View", lateral ? "Lateral view: only frontal (PA or AP) views are supported." : v === "AP" ? "AP view (often portable, bedside): the heart looks larger and accuracy is lower than for PA." : v ? `View ${v}.` : "View not recorded: confirm it is a frontal view.");
    const age = meta.age;
    add("D4", age != null && age < 18 ? "fail" : age != null ? "pass" : "warn", "Age", age != null ? (age < 18 ? `Age ${age}: children are out of scope (the model was trained on adults).` : `Adult (age ${age}).`) : "Age not recorded: confirm the patient is an adult.");
    if (meta.burnedIn) add("D5", "warn", "Burned-in annotation", "The file says it contains burned-in annotation (text drawn into the pixels).");
    if (meta.identifiers && meta.identifiers.length) add("D6", "info", "Identifiers in the file", `The header holds ${meta.identifiers.join(", ")}. They are masked here and never stored, but please use de-identified files only.`);
    return out;
  }

  /* ---------- DICOM reading (needs dicomParser in the browser) ---------- */

  const TS = { "1.2.840.10008.1.2": "Implicit VR Little Endian", "1.2.840.10008.1.2.1": "Explicit VR Little Endian", "1.2.840.10008.1.2.4.50": "JPEG Baseline" };
  /** "062Y" -> 62, "006M" -> 0. */
  function parseAge(s) {
    const m = /^(\d{1,3})([DWMY])?$/i.exec(String(s || "").trim());
    if (!m) return null;
    const n = Number(m[1]), u = (m[2] || "Y").toUpperCase();
    return u === "Y" ? n : u === "M" ? Math.floor(n / 12) : 0;
  }

  /**
   * Reads a DICOM file. Returns { meta, gray?:{gray,w,h}, jpeg?:Uint8Array } - for JPEG Baseline the caller decodes the
   * returned JPEG bytes with the browser (createImageBitmap), then applies meta.invert. Throws a plain-language error for
   * anything v2.0 does not support.
   */
  function readDicom(buffer, parser) {
    parser = parser || global.dicomParser;
    if (!parser) throw new Error("The DICOM reader did not load.");
    const bytes = new Uint8Array(buffer);
    let ds;
    try { ds = parser.parseDicom(bytes); } catch (e) { throw new Error("This does not look like a valid DICOM file."); }
    const str = (t) => (ds.string(t) || "").trim();
    const ts = str("x00020010");
    if (!TS[ts]) throw new Error(`This DICOM uses a compression (transfer syntax ${ts || "unknown"}) that v2.0 cannot read. Export it as uncompressed DICOM, PNG or JPEG.`);
    const ids = [["x00100010", "patient name"], ["x00100020", "patient ID"], ["x00100030", "date of birth"], ["x00080050", "accession number"], ["x00080080", "institution"]].filter(([t]) => str(t)).map(([, n]) => n);
    const meta = {
      transferSyntax: TS[ts], modality: str("x00080060"), bodyPart: str("x00180015"), view: str("x00185101"),
      age: parseAge(str("x00101010")), sex: str("x00100040"), photometric: str("x00280004"),
      rows: ds.uint16("x00280010"), cols: ds.uint16("x00280011"), bitsAllocated: ds.uint16("x00280100"), bitsStored: ds.uint16("x00280101"),
      signed: ds.uint16("x00280103") === 1, samples: ds.uint16("x00280002") || 1,
      slope: Number(str("x00281053") || 1), intercept: Number(str("x00281052") || 0),
      windowCentre: Number((str("x00281050") || "").split("\\")[0]) || null, windowWidth: Number((str("x00281051") || "").split("\\")[0]) || null,
      burnedIn: /^YES$/i.test(str("x00280301")), identifiers: ids,
    };
    meta.invert = meta.photometric === "MONOCHROME1";
    if (meta.samples !== 1) throw new Error("Colour DICOM images are not supported: chest X-rays are grey-scale.");
    if (!meta.rows || !meta.cols || meta.rows * meta.cols > 50e6) throw new Error("The DICOM image size is missing or too large to read safely.");
    if (ts !== "1.2.840.10008.1.2.4.50" && meta.bitsAllocated !== 8 && meta.bitsAllocated !== 16) throw new Error(`DICOM images with ${meta.bitsAllocated} bits per pixel are not supported.`);
    const el = ds.elements.x7fe00010;
    if (!el) throw new Error("The DICOM file has no image data.");
    if (ts === "1.2.840.10008.1.2.4.50") {
      const frame = parser.readEncapsulatedPixelDataFromFragments ? parser.readEncapsulatedPixelDataFromFragments(ds, el, 0) : null;
      if (!frame) throw new Error("Could not read the JPEG image inside the DICOM file.");
      return { meta, jpeg: frame };
    }
    const n = meta.rows * meta.cols, raw = new Float64Array(n);
    if (el.length < n * (meta.bitsAllocated === 16 ? 2 : 1)) throw new Error("The DICOM pixel data is shorter than the image size says: the file may be damaged.");
    const dv = new DataView(bytes.buffer, bytes.byteOffset + el.dataOffset, el.length);
    for (let i = 0; i < n; i++) {
      let v = meta.bitsAllocated === 16 ? (meta.signed ? dv.getInt16(i * 2, true) : dv.getUint16(i * 2, true)) : dv.getUint8(i);
      raw[i] = v * meta.slope + meta.intercept;
    }
    return { meta, gray: { gray: windowTo8bit(raw, meta), w: meta.cols, h: meta.rows } };
  }

  /** Stored values -> 0..255 using the file's window, or the 0.5th-99.5th percentile range if it has none. */
  function windowTo8bit(raw, meta) {
    let lo, hi;
    if (meta.windowCentre != null && meta.windowWidth) { lo = meta.windowCentre - meta.windowWidth / 2; hi = meta.windowCentre + meta.windowWidth / 2; }
    else { const s = Array.from(raw).sort((a, b) => a - b); lo = s[Math.floor(s.length * 0.005)]; hi = s[Math.floor(s.length * 0.995)]; }
    const g = new Float64Array(raw.length), span = Math.max(1e-6, hi - lo);
    for (let i = 0; i < raw.length; i++) { let v = ((raw[i] - lo) / span) * 255; v = v < 0 ? 0 : v > 255 ? 255 : v; g[i] = meta.invert ? 255 - v : v; }
    return g;
  }

  /* ---------- SHA-256 of bytes ---------- */
  const K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  /** Pure-JavaScript SHA-256 of a Uint8Array (used when the browser's crypto.subtle is unavailable, and in Node tests). */
  function sha256BytesSync(u8) {
    const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const len = u8.length, total = Math.ceil((len + 9) / 64) * 64, w = new Int32Array(64);
    // message length in bits as a 64-bit big-endian number at the end of the padded message
    const bitsHi = Math.floor(len / 0x20000000), bitsLo = (len * 8) >>> 0;
    const byteAt = (i) => {
      if (i < len) return u8[i];
      if (i === len) return 0x80;
      const k = i - (total - 8);
      if (k < 0) return 0;
      return k < 4 ? (bitsHi >>> ((3 - k) * 8)) & 0xff : (bitsLo >>> ((7 - k) * 8)) & 0xff;
    };
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let o = 0; o < total; o += 64) {
      const inside = o + 64 <= len;
      for (let i = 0; i < 16; i++) { const p = o + 4 * i; w[i] = inside ? (u8[p] << 24) | (u8[p + 1] << 16) | (u8[p + 2] << 8) | u8[p + 3] : (byteAt(p) << 24) | (byteAt(p + 1) << 16) | (byteAt(p + 2) << 8) | byteAt(p + 3); }
      for (let i = 16; i < 64; i++) { const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3), s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10); w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0; }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    return H.map((x) => (x >>> 0).toString(16).padStart(8, "0")).join("");
  }
  /** SHA-256 hex of bytes: the browser's built-in crypto when available (fast), otherwise the pure-JS version. */
  async function sha256Bytes(u8) {
    const c = global.crypto && global.crypto.subtle;
    if (c) { try { const d = await c.digest("SHA-256", u8); return Array.from(new Uint8Array(d)).map((b) => b.toString(16).padStart(2, "0")).join(""); } catch (e) { /* fall through */ } }
    return sha256BytesSync(u8);
  }

  const api = { PREP_VERSION, SIZE, toGray, axisWeights, prepare, transform, stats, qualityChecks, dicomChecks, readDicom, windowTo8bit, parseAge, sha256Bytes, sha256BytesSync, mean };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.RadImagingInput = api;
})(typeof window !== "undefined" ? window : globalThis);
