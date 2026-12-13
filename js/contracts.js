/* contracts.js - RadSentinel v3.0: the ledger's rules ("smart contracts" written as plain functions).
 *
 * Every node runs exactly these rules, in block order, so every node reaches the same decision about every record.
 * A record that breaks a rule is not put in a block. A request that is allowed by the format but refused by a rule
 * (for example data access after consent was withdrawn) is still recorded, with the refusal, so refusals are auditable.
 *
 * Record envelope: { type, org, nonce, time, body, sigs:[{org, sig}] }
 *   id    = SHA-256 of canon({chainId, type, org, nonce, time, body}); the same object is what the org key(s) sign.
 *   time  = the submitter's own clock ("locally asserted"); rules about expiry use the block's time instead.
 *   nonce = random; together with the id it stops a record being replayed (the same id is never accepted twice).
 *
 * Record types and who must sign
 *   governance (two different organisations must sign): ADD_NODE, REMOVE_NODE, ROTATE_KEY, ARTEFACT_APPROVE, ARTEFACT_RETIRE
 *   one organisation (record.org) signs: ISSUE_CERT, REVOKE_CERT, CONSENT_GRANT, CONSENT_REVOKE, ACCESS, IMAGE, ANALYSIS,
 *   REPORT (which also carries the radiologist's own signature), ERASURE
 *
 * What these rules do NOT establish: that a consent was informed or legally valid, that an image belongs to the right
 * patient, that the AI was right, or who a pseudonymous signer is in the real world. They establish that what was
 * recorded is unchanged, in order, and was allowed by the recorded permissions at that point in the chain.
 */
(function (global) {
  "use strict";
  const PV = global.RadProvenance || (typeof require !== "undefined" ? require("./provenance.js") : null);
  const GOV = new Set(["ADD_NODE", "REMOVE_NODE", "ROTATE_KEY", "ARTEFACT_APPROVE", "ARTEFACT_RETIRE"]);
  const ORG = new Set(["ISSUE_CERT", "REVOKE_CERT", "CONSENT_GRANT", "CONSENT_REVOKE", "ACCESS", "IMAGE", "ANALYSIS", "REPORT", "ERASURE"]);
  const PURPOSES = ["care", "research", "teaching"], SCOPES = ["image", "analysis", "report"];
  const ARTEFACT_KINDS = ["mdl", "prep", "thr", "ref", "tpl"];

  /** Layered state: a block is checked on a child layer and only merged into the parent if the whole block is valid,
   *  so a bad block never changes anything and no full copy of the state is needed. */
  class State {
    constructor(parent) { this.parent = parent || null; this.t = new Map(); }
    tab(name) { if (!this.t.has(name)) this.t.set(name, new Map()); return this.t.get(name); }
    get(name, k) { const m = this.t.get(name); if (m && m.has(k)) return m.get(k); return this.parent ? this.parent.get(name, k) : undefined; }
    has(name, k) { return this.get(name, k) !== undefined; }
    set(name, k, v) { this.tab(name).set(k, v); }
    /** Every value in a table (parent first, then overrides). Used only for small tables (nodes, orgs). */
    all(name) { const out = new Map(this.parent ? this.parent.all(name) : []); const m = this.t.get(name); if (m) m.forEach((v, k) => out.set(k, v)); return out; }
    fork() { return new State(this); }
    commit() { if (!this.parent) return; this.t.forEach((m, name) => m.forEach((v, k) => this.parent.set(name, k, v))); this.t = new Map(); }
  }

  const fail = (reason) => ({ ok: false, reason });
  const okR = (extra) => Object.assign({ ok: true }, extra || {});
  const signedPart = (chainId, r) => ({ chainId, type: r.type, org: r.org, nonce: r.nonce, time: r.time, body: r.body });
  const recordId = (chainId, r) => PV.sha256Hex(PV.canon(signedPart(chainId, r)));
  const activeOrgs = (st) => [...st.all("orgs").entries()].filter(([, o]) => o.active).map(([k]) => k);

  /** Checks the organisation signature(s) on a record. Governance needs two different active organisations. */
  async function checkSigs(st, chainId, r) {
    const sigs = Array.isArray(r.sigs) ? r.sigs : [];
    const need = GOV.has(r.type) ? 2 : 1, seen = new Set();
    for (const s of sigs) {
      const o = st.get("orgs", s.org);
      if (!o || !o.active || seen.has(s.org)) continue;
      if (!GOV.has(r.type) && s.org !== r.org) continue;
      if (await PV.verify(o.pub, signedPart(chainId, r), s.sig)) seen.add(s.org);
    }
    return seen.size >= need ? null : `needs ${need} valid organisation signature(s)${need === 2 ? " from two different organisations" : " from " + r.org}`;
  }

  /** Is there an active consent letting org use this study for this purpose and scope at block time? */
  function consentFor(st, token, org, purpose, scope, when) {
    const ids = st.get("consentsByStudy", token) || [];
    for (const id of ids) {
      const c = st.get("consents", id);
      if (!c || c.revoked) continue;
      if (c.purpose !== purpose || !c.recipients.includes(org) || !c.scope.includes(scope)) continue;
      if (c.expiry && when > c.expiry) continue;
      return c;
    }
    return null;
  }
  function whyNoConsent(st, token, org, purpose, scope, when) {
    const ids = st.get("consentsByStudy", token) || [];
    if (!ids.length) return "no consent recorded for this study";
    const cs = ids.map((i) => st.get("consents", i));
    if (!cs.some((c) => c.purpose === purpose)) return `no consent for the purpose "${purpose}"`;
    if (!cs.some((c) => c.purpose === purpose && c.recipients.includes(org))) return `${org} is not a named recipient`;
    if (!cs.some((c) => c.purpose === purpose && c.recipients.includes(org) && c.scope.includes(scope))) return `consent does not cover "${scope}"`;
    if (cs.every((c) => c.revoked || c.purpose !== purpose)) return "consent was withdrawn";
    return "consent has expired";
  }
  const study = (st, token) => st.get("studies", token);
  const studyOpen = (st, token) => { const s = study(st, token); return !s ? "unknown study token" : s.erased ? "this study was erased" : null; };

  /**
   * Applies one record to the state (or explains why it is rejected). ctx = { chainId, height, blockTime }.
   * Returns { ok, reason?, outcome? }. Never throws for bad input.
   */
  async function apply(st, r, ctx) {
    try {
      if (!r || typeof r !== "object" || !r.body || typeof r.body !== "object") return fail("malformed record");
      if (!GOV.has(r.type) && !ORG.has(r.type)) return fail("unknown record type " + r.type);
      if (typeof r.nonce !== "string" || r.nonce.length < 16) return fail("missing or short nonce");
      const id = await recordId(ctx.chainId, r);
      if (r.id && r.id !== id) return fail("record id does not match its content");
      if (st.has("ids", id)) return fail("replay: this record is already on the ledger");
      const sigErr = await checkSigs(st, ctx.chainId, r); if (sigErr) return fail(sigErr);
      const b = r.body, when = ctx.blockTime;
      const res = await RULES[r.type](st, r, b, ctx, id, when);
      if (res.ok) { st.set("ids", id, { height: ctx.height, type: r.type }); }
      return Object.assign(res, { id });
    } catch (e) { return fail("rule error: " + e.message); }
  }

  const RULES = {
    /* ----- governance ----- */
    async ADD_NODE(st, r, b) {
      if (!b.node || !b.org || !b.endorsePub) return fail("ADD_NODE needs node, org and endorsePub");
      if (st.has("nodes", b.node)) return fail("node already exists");
      if (!st.has("orgs", b.org)) { if (!b.orgPub) return fail("a new organisation needs orgPub"); st.set("orgs", b.org, { pub: b.orgPub, name: b.name || b.org, active: true }); }
      st.set("nodes", b.node, { org: b.org, endorsePub: b.endorsePub, active: true }); return okR();
    },
    async REMOVE_NODE(st, r, b) { const n = st.get("nodes", b.node); if (!n || !n.active) return fail("no such active node"); st.set("nodes", b.node, Object.assign({}, n, { active: false })); return okR(); },
    async ROTATE_KEY(st, r, b) {
      const n = st.get("nodes", b.node); if (!n || !n.active) return fail("no such active node");
      if (!b.endorsePub) return fail("ROTATE_KEY needs the new endorsePub");
      const old = st.get("retiredKeys", b.node) || [];
      st.set("retiredKeys", b.node, old.concat([n.endorsePub.x]));
      st.set("nodes", b.node, Object.assign({}, n, { endorsePub: b.endorsePub }));
      if (b.orgPub) { const o = st.get("orgs", n.org); st.set("orgs", n.org, Object.assign({}, o, { pub: b.orgPub })); }
      return okR();
    },
    async ARTEFACT_APPROVE(st, r, b) {
      if (!ARTEFACT_KINDS.includes(b.kind) || !/^[0-9a-f]{64}$/.test(b.hash || "") || !b.version) return fail("ARTEFACT_APPROVE needs kind, version and a SHA-256 hash");
      if (st.has("artefacts", b.hash)) return fail("artefact already registered");
      st.set("artefacts", b.hash, { kind: b.kind, version: b.version, status: "approved" }); return okR();
    },
    async ARTEFACT_RETIRE(st, r, b) { const a = st.get("artefacts", b.hash); if (!a || a.status !== "approved") return fail("artefact is not approved"); st.set("artefacts", b.hash, Object.assign({}, a, { status: "retired" })); return okR(); },

    /* ----- identities of people who sign reports ----- */
    async ISSUE_CERT(st, r, b) {
      if (!b.certId || !b.subject || !b.role || !b.pub || !b.validFrom || !b.validTo) return fail("ISSUE_CERT needs certId, subject, role, pub, validFrom and validTo");
      if (st.has("certs", b.certId)) return fail("certificate id already used");
      st.set("certs", b.certId, { issuer: r.org, subject: b.subject, role: b.role, pub: b.pub, validFrom: b.validFrom, validTo: b.validTo, revoked: false }); return okR();
    },
    async REVOKE_CERT(st, r, b, ctx) {
      const c = st.get("certs", b.certId); if (!c) return fail("unknown certificate");
      if (c.issuer !== r.org) return fail("only the issuing organisation can revoke a certificate");
      if (c.revoked) return fail("already revoked");
      st.set("certs", b.certId, Object.assign({}, c, { revoked: true, revokedAt: ctx.blockTime, revokedHeight: ctx.height })); return okR();
    },

    /* ----- consent and access ----- */
    async CONSENT_GRANT(st, r, b, ctx, id) {
      const need = ["consentId", "studyToken", "subject", "purpose", "recipients", "scope", "formVersion", "evidenceCommit"];
      const miss = need.filter((k) => b[k] === undefined || b[k] === ""); if (miss.length) return fail("CONSENT_GRANT is missing " + miss.join(", "));
      if (!PURPOSES.includes(b.purpose)) return fail("purpose must be one of " + PURPOSES.join(", "));
      if (!Array.isArray(b.recipients) || !b.recipients.length || !b.recipients.every((o) => st.has("orgs", o))) return fail("recipients must be known organisations");
      if (!Array.isArray(b.scope) || !b.scope.length || !b.scope.every((s) => SCOPES.includes(s))) return fail("scope must use " + SCOPES.join(", "));
      if (!["patient", "representative"].includes(b.subject)) return fail('subject must be "patient" or "representative"');
      if (b.subject === "representative" && !b.authorityCommit) return fail("a representative's consent needs a commitment to the evidence of their authority");
      if (st.has("consents", b.consentId)) return fail("consent id already used");
      let s = study(st, b.studyToken);
      if (s && s.erased) return fail("this study was erased");
      if (!s) { s = { owner: r.org, erased: false }; st.set("studies", b.studyToken, s); }
      st.set("consents", b.consentId, { studyToken: b.studyToken, recordedBy: r.org, subject: b.subject, purpose: b.purpose, recipients: b.recipients.slice(), scope: b.scope.slice(), expiry: b.expiry || null, formVersion: b.formVersion, revoked: false, recordId: id });
      st.set("consentsByStudy", b.studyToken, (st.get("consentsByStudy", b.studyToken) || []).concat([b.consentId]));
      return okR();
    },
    async CONSENT_REVOKE(st, r, b, ctx) {
      const c = st.get("consents", b.consentId); if (!c) return fail("unknown consent");
      if (c.recordedBy !== r.org) return fail("only the organisation that recorded the consent can record its withdrawal");
      if (c.revoked) return fail("already withdrawn");
      // Withdrawal works forwards only: what was done lawfully before stays on the ledger and stays checkable.
      st.set("consents", b.consentId, Object.assign({}, c, { revoked: true, revokedAt: ctx.blockTime, revokedHeight: ctx.height })); return okR();
    },
    async ACCESS(st, r, b, ctx) {
      if (!b.studyToken || !b.purpose || !b.scope || !b.requestNonce) return fail("ACCESS needs studyToken, purpose, scope and requestNonce");
      const key = r.org + "|" + b.requestNonce; if (st.has("requests", key)) return fail("replay: this access request was already made");
      st.set("requests", key, true);
      const closed = studyOpen(st, b.studyToken);
      const c = closed ? null : consentFor(st, b.studyToken, r.org, b.purpose, b.scope, ctx.blockTime);
      const outcome = c ? "granted" : "denied: " + (closed || whyNoConsent(st, b.studyToken, r.org, b.purpose, b.scope, ctx.blockTime));
      st.set("accessLog", key, { org: r.org, studyToken: b.studyToken, purpose: b.purpose, scope: b.scope, outcome, height: ctx.height });
      return okR({ outcome });
    },

    /* ----- the reporting lifecycle ----- */
    async IMAGE(st, r, b, ctx, id) {
      if (!b.studyToken || !/^[0-9a-f]{64}$/.test(b.fileCommit || "") || !/^[0-9a-f]{64}$/.test(b.pixelCommit || "") || b.canon !== "rs-px-1") return fail("IMAGE needs studyToken, fileCommit, pixelCommit and canon rs-px-1");
      const closed = studyOpen(st, b.studyToken); if (closed) return fail(closed);
      if (!consentFor(st, b.studyToken, r.org, "care", "image", ctx.blockTime)) return fail("no active consent: " + whyNoConsent(st, b.studyToken, r.org, "care", "image", ctx.blockTime));
      const k = b.studyToken + "|" + b.fileCommit; if (st.has("imageKeys", k)) return fail("this image is already recorded for this study");
      st.set("imageKeys", k, id);
      st.set("images", id, { studyToken: b.studyToken, org: r.org, height: ctx.height }); return okR();
    },
    async ANALYSIS(st, r, b, ctx, id) {
      const im = st.get("images", b.imageId); if (!im) return fail("ANALYSIS must cite an image already on the ledger");
      const closed = studyOpen(st, im.studyToken); if (closed) return fail(closed);
      if (!consentFor(st, im.studyToken, r.org, "care", "analysis", ctx.blockTime)) return fail("no active consent: " + whyNoConsent(st, im.studyToken, r.org, "care", "analysis", ctx.blockTime));
      if (!/^[0-9a-f]{64}$/.test(b.resultCommit || "")) return fail("ANALYSIS needs a resultCommit");
      const a = b.artefacts || {};
      for (const k of ARTEFACT_KINDS) {
        const reg = st.get("artefacts", a[k]);
        if (!reg) return fail(`artefact ${k} (${String(a[k]).slice(0, 12)}...) was never approved`);
        if (reg.kind !== k) return fail(`artefact ${k} hash belongs to a different kind`);
        if (reg.status !== "approved") return fail(`artefact ${k} version ${reg.version} has been retired (rollback refused)`);
      }
      st.set("analyses", id, { imageId: b.imageId, studyToken: im.studyToken, artefacts: Object.assign({}, a), height: ctx.height }); return okR();
    },
    async REPORT(st, r, b, ctx, id) {
      const im = st.get("images", b.imageId); if (!im) return fail("REPORT must cite an image already on the ledger");
      if (b.studyToken !== im.studyToken) return fail("REPORT and image belong to different studies");
      const closed = studyOpen(st, im.studyToken); if (closed) return fail(closed);
      if (!consentFor(st, im.studyToken, r.org, "care", "report", ctx.blockTime)) return fail("no active consent: " + whyNoConsent(st, im.studyToken, r.org, "care", "report", ctx.blockTime));
      if (b.analysisId) { const an = st.get("analyses", b.analysisId); if (!an || an.imageId !== b.imageId) return fail("the cited analysis is not of this image"); }
      if (!/^[0-9a-f]{64}$/.test(b.contentCommit || "") || !/^[0-9a-f]{64}$/.test(b.fhirCommit || "")) return fail("REPORT needs contentCommit and fhirCommit");
      // versions: never overwrite; a correction is a new version that names the one it replaces
      if (b.reportVersion === 1) { if (b.supersedes) return fail("version 1 cannot supersede anything"); }
      else {
        const prev = st.get("reports", b.supersedes); if (!prev) return fail("a corrected report must name the version it replaces");
        if (prev.imageId !== b.imageId) return fail("a correction must be for the same image");
        if (st.get("superseded", b.supersedes)) return fail("that version was already replaced: correct the latest version");
        if (b.reportVersion !== prev.version + 1) return fail("report versions must go up by one");
      }
      // the radiologist's own signature, separate from the organisation's and from the nodes' endorsements
      const cert = st.get("certs", b.signerCert); if (!cert) return fail("unknown signer certificate");
      if (cert.revoked) return fail("the signer's certificate has been revoked");
      if (cert.role !== "radiologist" && cert.role !== "reporting radiographer") return fail("the signer's certificate does not allow report sign-off");
      if (ctx.blockTime < cert.validFrom || ctx.blockTime > cert.validTo) return fail("the signer's certificate is not valid at this time");
      if (!(await PV.verify(cert.pub, reportSignedPart(ctx.chainId, b), b.radSig))) return fail("the radiologist's signature does not match the report");
      if (b.supersedes) st.set("superseded", b.supersedes, id);
      st.set("reports", id, { imageId: b.imageId, studyToken: im.studyToken, version: b.reportVersion, signerCert: b.signerCert, height: ctx.height }); return okR();
    },
    async ERASURE(st, r, b, ctx) {
      const s = study(st, b.studyToken); if (!s) return fail("unknown study token");
      if (s.owner !== r.org) return fail("only the organisation that holds the study can record its erasure");
      if (s.erased) return fail("already erased");
      st.set("studies", b.studyToken, Object.assign({}, s, { erased: true, erasedHeight: ctx.height })); return okR();
    },
  };
  /** Exactly what a radiologist signs: the canonical content and FHIR commitments, the links and the version. */
  function reportSignedPart(chainId, b) { return { chainId, purpose: "rs-report-signature-1", imageId: b.imageId, analysisId: b.analysisId || null, reportVersion: b.reportVersion, supersedes: b.supersedes || null, contentCommit: b.contentCommit, fhirCommit: b.fhirCommit, signedAt: b.signedAt, signerCert: b.signerCert }; }

  const api = { State, apply, recordId, signedPart, reportSignedPart, consentFor, PURPOSES, SCOPES, ARTEFACT_KINDS, GOV, ORG, activeOrgs };
  global.RadContracts = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
