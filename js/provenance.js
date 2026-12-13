/* provenance.js - RadSentinel v3.0: canonical forms, salted commitments and the off-chain vault.
 *
 * Nothing in this file ever goes on the ledger by itself. It turns things that must stay private (an image, a report,
 * an AI result, a consent form) into short "commitments": a SHA-256 fingerprint of the thing mixed with a random secret
 * (the salt). Only the commitment goes on the ledger. Someone who later holds the thing AND its salt (a "receipt") can
 * show it matches; someone who holds only the ledger learns nothing about it.
 *
 *   canon(value)             canonical JSON: keys sorted, no spaces, integers and strings only (RFC 8785-compatible
 *                            for the value types used here), so every implementation produces the same bytes
 *   sha256Hex(bytes|string)  SHA-256 as lowercase hex (Web Crypto in browsers and Node 18+)
 *   commit(kind, digest, salt)  the salted commitment that goes on the ledger
 *   pixelsFromRGBA / pixelsFromDicom  canonical pixel bytes (rs-px-1, defined below) for the pixel fingerprint
 *   canonReportText(text)    canonical report content (Unicode NFC, LF line ends, no trailing spaces)
 *   Vault                    off-chain store of salts, encrypted with one AES-GCM key per study; erase() destroys the key
 *
 * Canonical pixel form rs-px-1 (what the pixel fingerprint covers):
 *   header  "rs-px-1|<source>|<width>|<height>|<photometric>|<encoding>\n"  then the values, row by row from the top left.
 *   source "rgb8":  decoded PNG/JPEG/bitmap pixels as R,G,B bytes (alpha dropped). PNG decoding is exact, so this is the
 *                   same everywhere; JPEG decoders may differ by one or two grey levels (measured in the experiments).
 *   source "dicom": the stored values after the Modality rescale (value x slope + intercept), written as signed 32-bit
 *                   little-endian integers when every value is a whole number, otherwise as 64-bit floats. The
 *                   photometric interpretation (MONOCHROME1/2) is recorded in the header, not applied: inverting is a
 *                   display step. No windowing, resizing or orientation change is applied. Compressed DICOM pixels are
 *                   decoded first (baseline JPEG: as rgb8, with the decoder caveat above).
 *   The header, not the file, carries the size and photometric value, so a DICOM header rewrite or a change of transfer
 *   syntax leaves the pixel fingerprint unchanged while the file fingerprint changes.
 */
(function (global) {
  "use strict";
  const subtle = () => (global.crypto && global.crypto.subtle) || require("crypto").webcrypto.subtle;
  const rand = (n) => { const b = new Uint8Array(n); (global.crypto || require("crypto").webcrypto).getRandomValues(b); return b; };
  const enc = new TextEncoder();
  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
  const b64u = (buf) => { let s = ""; new Uint8Array(buf).forEach((b) => { s += String.fromCharCode(b); }); return (typeof btoa !== "undefined" ? btoa(s) : Buffer.from(s, "binary").toString("base64")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
  const unb64u = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; const bin = typeof atob !== "undefined" ? atob(s) : Buffer.from(s, "base64").toString("binary"); return Uint8Array.from(bin, (c) => c.charCodeAt(0)); };

  /** Canonical JSON. Throws on anything that two implementations might write differently (non-integer numbers,
   *  undefined, functions), so a commitment can always be recomputed exactly. */
  function canon(v) {
    if (v === null) return "null";
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number") { if (!Number.isSafeInteger(v)) throw new Error("canon: only whole numbers are allowed (use strings for decimals): " + v); return String(v); }
    if (typeof v === "string") return JSON.stringify(v.normalize("NFC"));
    if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
    if (typeof v === "object") return "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
    throw new Error("canon: unsupported value " + typeof v);
  }
  async function sha256Hex(x) { const b = typeof x === "string" ? enc.encode(x) : x; return hex(await subtle().digest("SHA-256", b)); }
  const newSalt = () => hex(rand(16));             // 128-bit random salt
  const newToken = (p) => (p || "st_") + hex(rand(16)); // pseudonymous study token: random, means nothing outside the vault

  /** The salted commitment that goes on the ledger. digest is the SHA-256 of the private object. */
  function commit(kind, digest, salt) { return sha256Hex(canon({ v: "rs-commit-1", kind, digest, salt })); }

  /* ---------- canonical pixels (rs-px-1) ---------- */
  function header(source, w, h, photometric, encoding) { return enc.encode(`rs-px-1|${source}|${w}|${h}|${photometric}|${encoding}\n`); }
  function join(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; }
  /** Canonical bytes from decoded RGBA (canvas ImageData, pngjs, jpeg-js all give RGBA). */
  function pixelsFromRGBA(rgba, w, h, photometric) {
    const out = new Uint8Array(w * h * 3);
    for (let i = 0, j = 0; i < w * h; i++, j += 4) { out[i * 3] = rgba[j]; out[i * 3 + 1] = rgba[j + 1]; out[i * 3 + 2] = rgba[j + 2]; }
    return join(header("rgb8", w, h, photometric || "RGB", "u8"), out);
  }
  /** Canonical bytes from an uncompressed DICOM (parsed with dicomParser). */
  function pixelsFromDicom(bytes, parser) {
    parser = parser || global.dicomParser;
    const ds = parser.parseDicom(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
    const str = (t) => (ds.string(t) || "").trim();
    const rows = ds.uint16("x00280010"), cols = ds.uint16("x00280011"), ba = ds.uint16("x00280100"), signed = ds.uint16("x00280103") === 1;
    const slope = Number(str("x00281053") || 1), icpt = Number(str("x00281052") || 0), photo = str("x00280004") || "MONOCHROME2";
    const el = ds.elements.x7fe00010; if (!el || el.encapsulatedPixelData) throw new Error("pixelsFromDicom: compressed or missing pixel data; decode it first");
    const n = rows * cols, dv = new DataView(ds.byteArray.buffer, ds.byteArray.byteOffset + el.dataOffset, el.length);
    const vals = new Float64Array(n); let whole = true;
    for (let i = 0; i < n; i++) { const v = ba === 16 ? (signed ? dv.getInt16(i * 2, true) : dv.getUint16(i * 2, true)) : dv.getUint8(i); vals[i] = v * slope + icpt; if (whole && !Number.isInteger(vals[i])) whole = false; }
    const body = new Uint8Array(n * (whole ? 4 : 8)), bdv = new DataView(body.buffer);
    for (let i = 0; i < n; i++) whole ? bdv.setInt32(i * 4, vals[i], true) : bdv.setFloat64(i * 8, vals[i], true);
    return join(header("dicom", cols, rows, photo, whole ? "i32le" : "f64le"), body);
  }
  /** Any DICOM: uncompressed is read directly; baseline JPEG is decoded by decodeJpeg(bytes) -> {rgba,w,h}
   *  (the browser's decoder, or jpeg-js in Node) and written as rgb8 with the file's photometric value. */
  async function pixelsFromAnyDicom(bytes, parser, decodeJpeg) {
    parser = parser || global.dicomParser;
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes), ds = parser.parseDicom(u8), el = ds.elements.x7fe00010;
    if (el && !el.encapsulatedPixelData) return pixelsFromDicom(u8, parser);
    if (!decodeJpeg) throw new Error("pixelsFromAnyDicom: this DICOM is compressed; a JPEG decoder is needed");
    const frame = parser.readEncapsulatedPixelDataFromFragments(ds, el, 0), im = await decodeJpeg(frame);
    return pixelsFromRGBA(im.rgba, im.w, im.h, (ds.string("x00280004") || "MONOCHROME2").trim());
  }
  /** Privacy-preserving binding to the DICOM Study/Series/SOP Instance UIDs (committed, never written in clear). */
  function dicomUIDs(bytes, parser) {
    parser = parser || global.dicomParser;
    const ds = parser.parseDicom(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)), s = (t) => (ds.string(t) || "").trim();
    return [s("x0020000d"), s("x0020000e"), s("x00080018")].join("|");
  }

  /** Canonical report content: what the radiologist's signature covers (with the FHIR resource). Re-exporting a PDF,
   *  changing Windows/Mac line ends or trailing spaces does not change it; changing one visible character does. */
  function canonReportText(t) { return String(t).normalize("NFC").replace(/\r\n?/g, "\n").split("\n").map((l) => l.replace(/[ \t]+$/, "")).join("\n").replace(/^\n+|\n+$/g, ""); }

  /* ---------- keys and signatures (ECDSA P-256, SHA-256, raw r||s signatures) ---------- */
  const ALG = { name: "ECDSA", namedCurve: "P-256" }, SIG = { name: "ECDSA", hash: "SHA-256" };
  async function newKeyPair() { const k = await subtle().generateKey(ALG, true, ["sign", "verify"]); const pub = await subtle().exportKey("jwk", k.publicKey); return { priv: k.privateKey, pub: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y }, privJwk: await subtle().exportKey("jwk", k.privateKey) }; }
  async function importPriv(jwk) { return subtle().importKey("jwk", jwk, ALG, false, ["sign"]); }
  const pubCache = new Map();
  async function importPub(jwk) { const k = jwk.x + jwk.y; if (!pubCache.has(k)) pubCache.set(k, await subtle().importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, ALG, false, ["verify"])); return pubCache.get(k); }
  async function sign(priv, obj) { return b64u(await subtle().sign(SIG, priv, enc.encode(canon(obj)))); }
  async function verify(pubJwk, obj, sig) { try { return await subtle().verify(SIG, await importPub(pubJwk), unb64u(sig), enc.encode(canon(obj))); } catch (e) { return false; } }
  const keyId = (pub) => sha256Hex(canon({ crv: pub.crv, kty: pub.kty, x: pub.x, y: pub.y })).then((h) => "k_" + h.slice(0, 16));

  /* ---------- the off-chain vault ----------
   * Salts (and the token-to-study link) live here, encrypted with one AES-GCM key per study. erase(token) destroys that
   * key: the encrypted salts can no longer be opened, so the ledger commitments for that study can no longer be checked
   * against anything, by anyone. That loss is intended (it is how erasure works). What remains checkable after erasure:
   * that the chain is whole, every block was endorsed, and the records are in their original order. Receipts already
   * handed out keep working while their holder keeps them; the erasure procedure must also recall or delete those. */
  class Vault {
    constructor() { this.keys = new Map(); this.boxes = new Map(); this.erased = new Set(); }
    async open(token, label) {
      if (this.erased.has(token)) throw new Error("This study was erased: its key no longer exists.");
      if (!this.keys.has(token)) { this.keys.set(token, await subtle().generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"])); this.boxes.set(token, { label: null, salts: {} }); if (label) await this.put(token, "__label", label); }
      return token;
    }
    async put(token, name, value) {
      const key = this.keys.get(token); if (!key) throw new Error(this.erased.has(token) ? "This study was erased." : "Unknown study.");
      const iv = rand(12), ct = await subtle().encrypt({ name: "AES-GCM", iv }, key, enc.encode(String(value)));
      this.boxes.get(token).salts[name] = { iv: b64u(iv), ct: b64u(ct) };
    }
    async get(token, name) {
      const key = this.keys.get(token); if (!key) throw new Error(this.erased.has(token) ? "This study was erased: its secrets can no longer be read." : "Unknown study.");
      const b = this.boxes.get(token).salts[name]; if (!b) return null;
      return new TextDecoder().decode(await subtle().decrypt({ name: "AES-GCM", iv: unb64u(b.iv) }, key, unb64u(b.ct)));
    }
    /** Commits a digest under a fresh salt kept in the vault; returns the commitment. */
    async commitIn(token, name, kind, digest) { const salt = newSalt(); await this.put(token, name, salt); return commit(kind, digest, salt); }
    /** A receipt lets one verifier check one commitment: the salt for one named item. */
    async receipt(token, name) { return { token, name, salt: await this.get(token, name) }; }
    /** Crypto-shredding: destroys the study key. The encrypted boxes may remain (they are now unreadable). */
    erase(token) { this.keys.delete(token); this.erased.add(token); return { token, erased: true }; }
  }

  const api = { canon, sha256Hex, newSalt, newToken, commit, pixelsFromRGBA, pixelsFromDicom, pixelsFromAnyDicom, dicomUIDs, canonReportText, newKeyPair, importPriv, importPub, sign, verify, keyId, Vault, b64u, unb64u, hex, rand };
  global.RadProvenance = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
