/* lifecycle.js - RadSentinel v3.0: one study's journey through the ledger, written once and used by tile B, the tests
 * and the experiments.
 *
 *   consent -> access check -> IMAGE (file and pixel fingerprints) -> ANALYSIS (result + the 5 artefact versions)
 *           -> REPORT (radiologist-signed, versioned) -> later: verify any of them, withdraw consent, or erase
 *
 * Every private item is committed through the vault (provenance.js), so only salted fingerprints reach the ledger.
 * The local index (this.items) remembers which vault entry belongs to which ledger record; it is kept with the vault.
 */
(function (global) {
  "use strict";
  const PV = global.RadProvenance || require("./provenance.js");
  const LG = global.RadLedger || require("./ledger.js");
  const CT = global.RadContracts || require("./contracts.js");

  class Lifecycle {
    constructor(net, vault) { this.net = net; this.vault = vault || new PV.Vault(); this.items = new Map(); this.rads = {}; }
    async _one(rec) {
      const r = await this.net.submit([rec]);
      if (!r.ok) return { ok: false, reason: r.reason, refusals: r.refusals };
      if (r.rejected.length) return { ok: false, reason: r.rejected[0].reason };
      return { ok: true, id: rec.id, block: r.block, outcome: this.net.outcome(rec.id), ms: r.ms };
    }
    find(id) { for (const n of Object.values(this.net.nodes)) { if (n.behaviour.offline) continue; for (const b of n.blocks) { const r = b.records.find((x) => x.id === id); if (r) return { record: r, block: b }; } } return null; }

    /** Issues a signing certificate to a radiologist (keys made here; in a hospital they would live on a smart card). */
    async newRadiologist(org, subject, role, days) {
      const kp = await PV.newKeyPair(), certId = "cert_" + PV.newSalt().slice(0, 16), now = Date.now();
      const body = { certId, subject, role: role || "radiologist", pub: kp.pub, validFrom: new Date(now - 60000).toISOString(), validTo: new Date(now + (days || 365) * 864e5).toISOString() };
      const res = await this._one(await this.net.record("ISSUE_CERT", org, body));
      if (res.ok) this.rads[certId] = { certId, priv: kp.priv, pub: kp.pub, subject, org };
      return Object.assign(res, { certId });
    }
    /** Records a consent. The consent form itself stays off-chain; only a commitment to it is recorded. */
    async consent(org, token, o) {
      await this.vault.open(token);
      const consentId = "cons_" + PV.newSalt().slice(0, 16);
      const evidenceCommit = await this.vault.commitIn(token, consentId + ":evidence", "evidence", await PV.sha256Hex(o.formText || "consent form v1"));
      const body = { consentId, studyToken: token, subject: o.subject || "patient", purpose: o.purpose, recipients: o.recipients, scope: o.scope || ["image", "analysis", "report"], expiry: o.expiry || null, formVersion: o.formVersion || "rs-consent-form-1", evidenceCommit };
      if (body.subject === "representative") body.authorityCommit = await this.vault.commitIn(token, consentId + ":authority", "authority", await PV.sha256Hex(o.authorityText || "lasting power of attorney (health)"));
      const res = await this._one(await this.net.record("CONSENT_GRANT", org, body));
      return Object.assign(res, { consentId });
    }
    async revoke(org, consentId) { return this._one(await this.net.record("CONSENT_REVOKE", org, { consentId })); }
    async access(org, token, purpose, scope, requestNonce) { return this._one(await this.net.record("ACCESS", org, { studyToken: token, purpose, scope, requestNonce: requestNonce || PV.newSalt() })); }
    /** Anchors an image: salted fingerprints of the file bytes and of the canonical pixels (and the DICOM UIDs if any). */
    async anchorImage(org, token, im) {
      await this.vault.open(token);
      const tag = "img_" + PV.newSalt().slice(0, 12);
      const fileDigest = await PV.sha256Hex(im.fileBytes), pixelDigest = await PV.sha256Hex(im.pixelBytes);
      const body = { studyToken: token, canon: "rs-px-1", fileCommit: await this.vault.commitIn(token, tag + ":file", "file", fileDigest), pixelCommit: await this.vault.commitIn(token, tag + ":pixel", "pixel", pixelDigest), modality: im.modality || "CR", view: im.view || "PA" };
      if (im.uids) body.uidCommit = await this.vault.commitIn(token, tag + ":uid", "uid", await PV.sha256Hex(im.uids));
      const res = await this._one(await this.net.record("IMAGE", org, body));
      if (res.ok) this.items.set(res.id, { token, tag, kind: "IMAGE" });
      return res;
    }
    /** Anchors an AI analysis: a commitment to the canonical result and the five artefact hashes in clear (public). */
    async anchorAnalysis(org, token, imageId, result, artefacts) {
      const tag = "ana_" + PV.newSalt().slice(0, 12);
      const body = { imageId, resultCommit: await this.vault.commitIn(token, tag + ":result", "result", await PV.sha256Hex(PV.canon(result))), artefacts };
      const res = await this._one(await this.net.record("ANALYSIS", org, body));
      if (res.ok) this.items.set(res.id, { token, tag, kind: "ANALYSIS" });
      return res;
    }
    /** Anchors a signed report version. The radiologist signs the content and FHIR commitments with their own key. */
    async anchorReport(org, token, imageId, analysisId, text, fhir, certId, opts) {
      opts = opts || {};
      const rad = this.rads[certId], tag = "rep_" + PV.newSalt().slice(0, 12);
      const body = { studyToken: token, imageId, analysisId: analysisId || null, reportVersion: opts.version || 1, supersedes: opts.supersedes || null,
        contentCommit: await this.vault.commitIn(token, tag + ":content", "content", await PV.sha256Hex(PV.canonReportText(text))),
        fhirCommit: await this.vault.commitIn(token, tag + ":fhir", "fhir", await PV.sha256Hex(PV.canon(fhir))),
        signedAt: opts.signedAt || new Date().toISOString(), signerCert: certId };
      body.radSig = await PV.sign((opts.signWith || rad).priv, CT.reportSignedPart(this.net.chainId, body));
      const res = await this._one(await this.net.record("REPORT", org, body));
      if (res.ok) this.items.set(res.id, { token, tag, kind: "REPORT" });
      return res;
    }
    async erase(org, token) { const res = await this._one(await this.net.record("ERASURE", org, { studyToken: token })); if (res.ok) this.vault.erase(token); return res; }

    /** Verifies an item against its ledger record using the vault's salt. field: file|pixel|result|content|fhir. */
    async verifyItem(recordId, field, digest) {
      const it = this.items.get(recordId); if (!it) return { ok: false, reason: "no local index entry for this record" };
      const f = this.find(recordId); if (!f) return { ok: false, reason: "record not found on the ledger" };
      let salt; try { salt = await this.vault.get(it.token, it.tag + ":" + field); } catch (e) { return { ok: false, reason: e.message, erased: true }; }
      const on = f.record.body[field + "Commit"];
      const c = await PV.commit(field, digest, salt);
      const rc = await LG.receipt(f.block, recordId), inc = await LG.checkReceipt(rc, this.net.nodePubs());
      return { ok: c === on && inc.ok, match: c === on, included: inc.ok, height: f.block.height, endorsers: inc.endorsers || [] };
    }
    /** Checks a report record's radiologist signature on its own (separately from the node endorsements). */
    async verifyReportSignature(recordId) {
      const f = this.find(recordId); if (!f) return { ok: false, reason: "not found" };
      const b = f.record.body, cert = this.net.anyLive().state.get("certs", b.signerCert);
      if (!cert) return { ok: false, reason: "unknown certificate" };
      const sigOk = await PV.verify(cert.pub, CT.reportSignedPart(this.net.chainId, b), b.radSig);
      return { ok: sigOk, signer: cert.subject, role: cert.role, issuer: cert.issuer, revokedLater: cert.revoked && cert.revokedHeight > f.block.height };
    }
  }
  /** One hash per released artefact (data/imaging/versions.json): SHA-256 of canon({version, files' SHA-256s}).
   *  These are public, so they are written on the ledger in clear. */
  const KIND = { model: "mdl", preparation: "prep", thresholds: "thr", reference: "ref", templates: "tpl" };
  async function artefactHashes(versions) {
    const out = {}, list = [];
    for (const [name, a] of Object.entries(versions.artefacts)) {
      const k = KIND[name]; if (!k) continue;
      const h = await PV.sha256Hex(PV.canon({ version: a.version, files: a.files.map((f) => f.sha256) }));
      out[k] = h; list.push({ kind: k, version: a.version, hash: h });
    }
    return { byKind: out, list };
  }
  const api = { Lifecycle, artefactHashes };
  global.RadLifecycle = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
