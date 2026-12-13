/* test_ledger.js - tests for the RadSentinel v3.0 provenance ledger (run: node tests/test_ledger.js).
 * Covers: canonical JSON, commitments, canonical pixels and report text, Merkle proofs, the full study lifecycle,
 * every consent case, replay, artefact approval/retirement/rollback, report versions and corrections, radiologist
 * certificates and signatures, erasure, and the node faults that can be shown inside one process (offline node,
 * invalid key, equivocation, two colluding nodes, stale and future blocks, key rotation). The separate-process network
 * tests are in tools/ledger_experiments.js.
 */
const fs = require("fs"), path = require("path"), assert = require("assert");
const PV = require("../js/provenance.js"), CT = require("../js/contracts.js"), LG = require("../js/ledger.js"), { Lifecycle } = require("../js/lifecycle.js");
const dicomParser = require("../js/vendor/dicom-parser/dicomParser.min.js");
const ROOT = path.join(__dirname, "..");
let n = 0; const ok = (c, m) => { assert.ok(c, m); n++; };
const A = (h) => ({ mdl: h("m1"), prep: h("p1"), thr: h("t1"), ref: h("r1"), tpl: h("tp1") });

(async () => {
  /* ---------- canonical forms and commitments ---------- */
  ok(PV.canon({ b: 1, a: [true, null, "x"] }) === '{"a":[true,null,"x"],"b":1}', "canonical JSON sorts keys and has no spaces");
  assert.throws(() => PV.canon({ x: 0.5 })); n++;
  ok(PV.canon({ s: "é" }) === PV.canon({ s: "é" }), "canonical JSON normalises Unicode (NFC)");
  const d = await PV.sha256Hex("abc");
  ok(d === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 of 'abc' matches the standard test vector");
  const s1 = PV.newSalt(), s2 = PV.newSalt();
  ok(s1 !== s2 && s1.length === 32, "salts are 128-bit and random");
  ok(await PV.commit("file", d, s1) !== await PV.commit("file", d, s2), "the same object under two salts gives unlinkable commitments");
  ok(await PV.commit("file", d, s1) !== await PV.commit("pixel", d, s1), "commitments are separated by kind");
  ok(PV.canonReportText("Line one  \r\nLine two\t\r\n\r\n") === "Line one\nLine two", "report text: line ends and trailing spaces do not matter");
  ok(PV.canonReportText("No effusion.") !== PV.canonReportText("No effusion,"), "report text: one changed character matters");

  /* canonical pixels */
  const rgba = new Uint8Array([1, 2, 3, 255, 4, 5, 6, 0]);
  const px = PV.pixelsFromRGBA(rgba, 2, 1), head = new TextDecoder().decode(px.slice(0, px.indexOf(10) + 1));
  ok(head === "rs-px-1|rgb8|2|1|RGB|u8\n" && px.length === head.length + 6 && px[head.length + 3] === 4, "rgb8 canonical pixels drop alpha and keep R,G,B order");
  const rgba2 = new Uint8Array(rgba); rgba2[7] = 128;
  ok(Buffer.compare(Buffer.from(px), Buffer.from(PV.pixelsFromRGBA(rgba2, 2, 1))) === 0, "alpha changes do not change the pixel fingerprint");
  const dcm = new Uint8Array(fs.readFileSync(path.join(ROOT, "tests/fixtures/ledger/cxr_u16.dcm")));
  const dpx = PV.pixelsFromDicom(dcm, dicomParser), dh = new TextDecoder().decode(dpx.slice(0, 80)).split("\n")[0];
  ok(dh === "rs-px-1|dicom|512|512|MONOCHROME2|i32le", "DICOM canonical pixels carry size, photometric and encoding: " + dh);
  const v0 = new DataView(dpx.buffer, dpx.byteOffset + dh.length + 1).getInt32(0, true), raw0 = new DataView(dcm.buffer, dcm.byteOffset + dicomParser.parseDicom(dcm).elements.x7fe00010.dataOffset).getUint16(0, true);
  ok(v0 === raw0 - 1024, "the Modality rescale (slope 1, intercept -1024) is applied to stored values");
  const jpeg = require("jpeg-js"), dec = async (f) => { const r = jpeg.decode(Buffer.from(f), { useTArray: true, formatAsRGBA: true }); return { rgba: r.data, w: r.width, h: r.height }; };
  const dcm1 = new Uint8Array(fs.readFileSync(path.join(ROOT, "data/imaging/demo/rsna_cxr_pa_monochrome1.dcm")));
  ok(/^rs-px-1\|rgb8\|1024\|1024\|MONOCHROME1\|u8/.test(new TextDecoder().decode((await PV.pixelsFromAnyDicom(dcm1, dicomParser, dec)).slice(0, 60))), "JPEG DICOM: decoded to rgb8; MONOCHROME1 is recorded, not applied");
  ok(PV.dicomUIDs(dcm, dicomParser).split("|").length === 3, "DICOM study/series/instance UIDs are read for the uid commitment");

  /* Merkle */
  for (const m of [1, 2, 3, 5, 8, 13]) {
    const ids = await Promise.all(Array.from({ length: m }, (_, i) => PV.sha256Hex("r" + i))), root = await LG.merkleRoot(ids);
    let all = true; for (let i = 0; i < m; i++) all = all && await LG.verifyProof(ids[i], await LG.merkleProof(ids, i), root);
    ok(all, `Merkle proofs verify for every one of ${m} records`);
    ok(!(await LG.verifyProof(await PV.sha256Hex("other"), await LG.merkleProof(ids, 0), root)), `a record not in the tree fails (${m})`);
  }

  /* ---------- a network with approved artefacts ---------- */
  const H = (s) => require("crypto").createHash("sha256").update(s).digest("hex");
  const arts = Object.entries(A(H)).map(([kind, hash]) => ({ kind, version: kind + "-1.0", hash }));
  const net = await LG.LocalNetwork.create({ artefacts: arts });
  const L = new Lifecycle(net);
  ok(Object.keys(net.nodes).length === 3 && LG.quorum(net.nodes.nA.state) === 2, "three nodes, two endorsements needed");

  // certificates and consent
  const rad = await L.newRadiologist("HA", "rad_pseudonym_01");
  ok(rad.ok, "Hospital A issues a radiologist certificate");
  const tok = PV.newToken();
  const c1 = await L.consent("HA", tok, { purpose: "care", recipients: ["HA"] });
  ok(c1.ok, "consent for care is recorded (only a commitment to the form)");
  const onChain = L.find(c1.id).record.body;
  ok(!JSON.stringify(onChain).includes("consent form"), "the consent form text is not on the ledger");

  // image, analysis, report
  const fileBytes = new Uint8Array(fs.readFileSync(path.join(ROOT, "data/imaging/demo/rsna_cxr_pa.dcm")));
  const im = await L.anchorImage("HA", tok, { fileBytes, pixelBytes: dpx, uids: PV.dicomUIDs(dcm, dicomParser), modality: "DX", view: "PA" });
  ok(im.ok, "image anchored: " + (im.reason || ""));
  ok((await L.verifyItem(im.id, "file", await PV.sha256Hex(fileBytes))).ok, "the same file verifies (fingerprint matches and the record is endorsed)");
  ok((await L.verifyItem(im.id, "pixel", await PV.sha256Hex(dpx))).ok, "the same pixels verify");
  const bad = new Uint8Array(dpx); bad[bad.length - 1] ^= 1;
  ok(!(await L.verifyItem(im.id, "pixel", await PV.sha256Hex(bad))).match, "one changed pixel bit is detected");
  const result = { decision: "drafted", scores: { Cardiomegaly: "0.8123" } };
  const an = await L.anchorAnalysis("HA", tok, im.id, result, A(H));
  ok(an.ok, "analysis anchored with the five approved artefact versions");
  ok((await L.verifyItem(an.id, "result", await PV.sha256Hex(PV.canon(result)))).ok, "the analysis result verifies");
  const text = "FINDINGS: Heart enlarged.\nIMPRESSION: Cardiomegaly.", fhir = { resourceType: "DiagnosticReport", status: "final", code: "36554-4" };
  const rp = await L.anchorReport("HA", tok, im.id, an.id, text, fhir, rad.certId);
  ok(rp.ok, "signed report anchored: " + (rp.reason || ""));
  ok((await L.verifyItem(rp.id, "content", await PV.sha256Hex(PV.canonReportText(text + "  \r\n")))).ok, "the report verifies after harmless line-end changes");
  ok(!(await L.verifyItem(rp.id, "content", await PV.sha256Hex(PV.canonReportText(text.replace("enlarged", "enlargad"))))).match, "a one-character edit to the report is detected");
  ok(!(await L.verifyItem(rp.id, "fhir", await PV.sha256Hex(PV.canon(Object.assign({}, fhir, { status: "amended" }))))).match, "a changed FHIR field is detected");
  const sv = await L.verifyReportSignature(rp.id);
  ok(sv.ok && sv.role === "radiologist" && sv.issuer === "HA", "the radiologist's own signature verifies separately from the node endorsements");

  // report versions
  const rp2 = await L.anchorReport("HA", tok, im.id, an.id, text + "\nADDENDUM: compare with prior.", fhir, rad.certId, { version: 2, supersedes: rp.id });
  ok(rp2.ok, "a correction is recorded as version 2, linked to version 1");
  ok(!(await L.anchorReport("HA", tok, im.id, an.id, text, fhir, rad.certId, { version: 2, supersedes: rp.id })).ok, "an already-replaced version cannot be replaced again");
  ok(!(await L.anchorReport("HA", tok, im.id, an.id, text, fhir, rad.certId, { version: 4, supersedes: rp2.id })).ok, "versions must go up by one");
  ok((await L.verifyItem(rp.id, "content", await PV.sha256Hex(PV.canonReportText(text)))).ok, "version 1 stays verifiable after correction");
  // forged radiologist signature
  const other = await PV.newKeyPair();
  ok(!(await L.anchorReport("HA", tok, im.id, an.id, text, fhir, rad.certId, { version: 3, supersedes: rp2.id, signWith: other })).ok, "a report signed with someone else's key is refused");

  /* ---------- model provenance ---------- */
  const A2 = Object.assign(A(H), { thr: H("t2") });
  ok(!(await L.anchorAnalysis("HA", tok, im.id, result, A2)).ok, "an analysis with an unapproved threshold file is refused");
  ok((await L._one(await net.record("ARTEFACT_APPROVE", "HA", { kind: "thr", version: "thr-1.1", hash: H("t2") }))).ok === false, "governance needs two organisations: one signature is refused");
  ok((await L._one(await net.record("ARTEFACT_APPROVE", "HA", { kind: "thr", version: "thr-1.1", hash: H("t2") }, "AU"))).ok, "two organisations approve thr-1.1");
  const an2 = await L.anchorAnalysis("HA", tok, im.id, result, A2);
  ok(an2.ok && L.find(an2.id).record.body.artefacts.thr === H("t2"), "the new analysis cites the new threshold version");
  ok((await L.verifyItem(an.id, "result", await PV.sha256Hex(PV.canon(result)))).ok && L.find(an.id).record.body.artefacts.thr === H("t1"), "the old analysis still verifies and still cites thr-1.0");
  ok((await L._one(await net.record("ARTEFACT_RETIRE", "HA", { hash: H("t1") }, "HB"))).ok, "thr-1.0 retired by two organisations");
  const rb = await L.anchorAnalysis("HA", tok, im.id, result, A(H));
  ok(!rb.ok && /retired/.test(rb.reason), "rollback to a retired version is refused");

  /* ---------- consent cases ---------- */
  const t2 = PV.newToken(), past = new Date(Date.now() - 864e5).toISOString();
  await L.consent("HA", t2, { purpose: "care", recipients: ["HA"] });
  await L.consent("HA", t2, { purpose: "research", recipients: ["HB"], scope: ["image"], expiry: past });
  const g = await L.access("HA", t2, "care", "image"); ok(g.outcome === "granted", "valid grant: access granted");
  const wp = await L.access("HA", t2, "teaching", "image"); ok(/^denied/.test(wp.outcome), "wrong purpose: denied (" + wp.outcome + ")");
  const wr = await L.access("HB", t2, "care", "image"); ok(/^denied/.test(wr.outcome) && /recipient/.test(wr.outcome), "wrong recipient: denied");
  const ex = await L.access("HB", t2, "research", "image"); ok(/expired/.test(ex.outcome), "expired grant: denied");
  const ws = await L.access("HA", t2, "care", "image"); ok(ws.outcome === "granted", "a repeated (new) request is allowed and logged again");
  const nonce = PV.newSalt(); await L.access("HA", t2, "care", "image", nonce);
  ok(!(await L.access("HA", t2, "care", "image", nonce)).ok, "a replayed request (same nonce) is refused");
  const rec = await net.record("ACCESS", "HA", { studyToken: t2, purpose: "care", scope: "image", requestNonce: PV.newSalt() });
  await net.submit([rec]); const again = await net.submit([JSON.parse(JSON.stringify(rec))]);
  ok(again.rejected.length === 1 && /replay/.test(again.rejected[0].reason), "a replayed record (same id) is refused");
  // withdrawal is forwards only
  const cons = net.nodes.nA.state.get("consentsByStudy", tok)[0];
  const rv = await L.revoke("HA", cons); ok(rv.ok, "consent withdrawn");
  ok(/withdrawn/.test((await L.access("HA", tok, "care", "image")).outcome), "after withdrawal: access denied and the denial is recorded");
  ok(!(await L.anchorImage("HA", tok, { fileBytes: new Uint8Array([1]), pixelBytes: new Uint8Array([2]) })).ok, "after withdrawal: new analysis work is refused");
  ok((await L.verifyItem(rp.id, "content", await PV.sha256Hex(PV.canonReportText(text)))).ok, "after withdrawal: earlier records remain verifiable");
  ok(!(await L.revoke("HB", cons)).ok, "only the recording organisation can record a withdrawal");
  // concurrent withdrawal and access in one block: block order decides, every node agrees
  const t3 = PV.newToken(), c3 = await L.consent("HA", t3, { purpose: "care", recipients: ["HA"] });
  const r1 = await net.record("CONSENT_REVOKE", "HA", { consentId: c3.consentId }), r2 = await net.record("ACCESS", "HA", { studyToken: t3, purpose: "care", scope: "image", requestNonce: PV.newSalt() });
  const both = await net.submit([r1, r2]);
  ok(both.ok && Object.values(net.nodes).every((nd) => /withdrawn/.test(nd.outcomes.get(r2.id))), "withdrawal and access in one block: the access after it is denied on every node");
  // representative consent
  ok(!(await L._one(await net.record("CONSENT_GRANT", "HA", { consentId: "c_rep", studyToken: PV.newToken(), subject: "representative", purpose: "care", recipients: ["HA"], scope: ["image"], formVersion: "f1", evidenceCommit: H("e") }))).ok, "a representative's consent without evidence of authority is refused");
  ok((await L.consent("HA", PV.newToken(), { purpose: "care", recipients: ["HA"], subject: "representative" })).ok, "a representative's consent with an authority commitment is recorded");

  /* ---------- certificates ---------- */
  const t4 = PV.newToken(); await L.consent("HA", t4, { purpose: "care", recipients: ["HA"] });
  const im4 = await L.anchorImage("HA", t4, { fileBytes: new Uint8Array([9, 9]), pixelBytes: new Uint8Array([7]) });
  const tr = await L.newRadiologist("HA", "trainee_01", "trainee");
  ok(!(await L.anchorReport("HA", t4, im4.id, null, text, fhir, tr.certId)).ok, "a trainee certificate cannot sign off a report");
  const rad2 = await L.newRadiologist("HA", "rad_02");
  const okRep = await L.anchorReport("HA", t4, im4.id, null, text, fhir, rad2.certId);
  ok(!(await L._one(await net.record("REVOKE_CERT", "HB", { certId: rad2.certId }))).ok, "only the issuer can revoke a certificate");
  ok((await L._one(await net.record("REVOKE_CERT", "HA", { certId: rad2.certId }))).ok, "the issuer revokes the certificate (for example a lost smart card)");
  ok(!(await L.anchorReport("HA", t4, im4.id, null, text, fhir, rad2.certId, { version: 2, supersedes: okRep.id })).ok, "a revoked certificate cannot sign new reports");
  const vs = await L.verifyReportSignature(okRep.id); ok(vs.ok && vs.revokedLater, "a report signed before revocation still verifies, marked as revoked later");

  /* ---------- erasure ---------- */
  const er = await L.erase("HA", t4);
  ok(er.ok, "erasure recorded and the study key destroyed");
  const after = await L.verifyItem(im4.id, "file", await PV.sha256Hex(new Uint8Array([9, 9])));
  ok(!after.ok && after.erased, "after erasure the commitment can no longer be checked by anyone (intended)");
  ok((await LG.verifyChain(net.nodes.nB.blocks, net.genesis.hash)).ok, "after erasure the chain itself still verifies in full");
  ok(/^denied: this study was erased/.test((await L.access("HA", t4, "care", "image")).outcome), "after erasure: every request is denied");

  /* ---------- full independent verification ---------- */
  const v = await LG.verifyChain(net.nodes.nC.blocks, net.genesis.hash);
  ok(v.ok && v.height === net.nodes.nC.tip().height, `an outsider replays all ${v.height} blocks and gets the same result`);
  ok(Object.values(net.nodes).every((nd) => nd.tip().hash === net.nodes.nA.tip().hash), "all three nodes hold the same chain");
  const copy = JSON.parse(JSON.stringify(net.nodes.nA.blocks));
  copy[5].records[0].body.studyToken = "st_forged";
  ok(!(await LG.verifyChain(copy, net.genesis.hash)).ok, "editing one old record breaks the chain");
  const copy2 = JSON.parse(JSON.stringify(net.nodes.nA.blocks)); copy2.splice(4, 1);
  ok(!(await LG.verifyChain(copy2, net.genesis.hash)).ok, "deleting one block breaks the chain");

  /* ---------- faults in one process ---------- */
  net.nodes.nB.behaviour.offline = true;
  const off = await L.access("HA", t2, "care", "image");
  ok(off.ok, "one node offline: blocks are still final (2 of 3)");
  net.nodes.nC.behaviour.offline = true;
  const off2 = await net.submit([await net.record("ACCESS", "HA", { studyToken: t2, purpose: "care", scope: "image", requestNonce: PV.newSalt() })]);
  ok(!off2.ok, "two nodes offline: nothing can be finalised (safety over availability)");
  net.nodes.nB.behaviour.offline = false; net.nodes.nC.behaviour.offline = false;
  // the nodes that were offline catch up from the others' final blocks
  for (const nd of [net.nodes.nB, net.nodes.nC]) for (const b of net.nodes.nA.blocks.slice(nd.blocks.length)) await nd.accept(b);
  ok(net.nodes.nB.tip().hash === net.nodes.nA.tip().hash && net.nodes.nC.tip().hash === net.nodes.nA.tip().hash, "returning nodes catch up and agree");
  // forged endorsement key
  const { block: fb } = await net.nodes[net.nodes.nA.leader(0)].propose([await net.record("ACCESS", "HA", { studyToken: t2, purpose: "care", scope: "image", requestNonce: PV.newSalt() })]);
  const rogue = await PV.newKeyPair();
  fb.endorsements = [{ node: "nA", sig: await PV.sign(rogue.priv, LG.endorsePart(fb.chainId, fb.height, fb.hash)) }, { node: "nB", sig: await PV.sign(rogue.priv, LG.endorsePart(fb.chainId, fb.height, fb.hash)) }];
  ok(!(await net.nodes.nC.accept(fb)).ok, "endorsements made with a key that is not on the ledger are refused");
  // a block containing a rule-breaking record, endorsed by a node that signs anything
  const leaderId = net.nodes.nA.leader(0), leader = net.nodes[leaderId];
  const evil = await leader.propose([], 3); evil.block.records = [await net.record("IMAGE", "HB", { studyToken: t4, canon: "rs-px-1", fileCommit: H("x"), pixelCommit: H("y") })];
  evil.block.merkleRoot = await LG.merkleRoot(evil.block.records.map((r) => r.id)); evil.block.hash = await LG.blockHash(evil.block);
  leader.behaviour.endorseAnything = true; const e1 = await leader.endorse(evil.block); leader.behaviour.endorseAnything = false;
  const honest = Object.values(net.nodes).filter((x) => x !== leader);
  const refs = await Promise.all(honest.map((x) => x.endorse(evil.block)));
  ok(e1.ok && refs.every((r) => !r.ok), "one malicious node endorses a rule-breaking block; the two honest nodes refuse (" + refs[0].reason + ")");
  // stale and future blocks
  const stale = JSON.parse(JSON.stringify(net.nodes.nA.blocks[3]));
  ok(!(await net.nodes.nB.endorse(stale)).ok, "a stale (old) block is refused");
  const { block: fut } = await leader.propose([], 6); fut.time = new Date(Date.now() + 5 * 60000).toISOString(); fut.hash = await LG.blockHash(fut);
  ok(/60 s/.test((await honest[0].endorse(fut)).reason), "a block timed 5 minutes in the future is refused");
  // equivocation: a node signs two different blocks at one height -> detected with evidence
  const h0 = net.nodes.nA.tip().height + 1, ldr = net.nodes[net.nodes.nA.leader(0)];
  const x1 = (await ldr.propose([await net.record("ACCESS", "HA", { studyToken: t2, purpose: "care", scope: "image", requestNonce: PV.newSalt() })])).block;
  const x2 = (await ldr.propose([await net.record("ACCESS", "HA", { studyToken: t2, purpose: "care", scope: "analysis", requestNonce: PV.newSalt() })])).block;
  const others = Object.values(net.nodes).filter((x) => x !== ldr);
  ldr.behaviour.equivocate = true;
  x1.endorsements.push((await ldr.endorse(x1)).e); x2.endorsements.push((await ldr.endorse(x2)).e);
  x1.endorsements.push((await others[0].endorse(x1)).e);
  ok(!(await others[0].endorse(x2)).ok, "an honest node will not endorse a second block at the same height");
  x2.endorsements.push((await others[1].endorse(x2)).e);
  for (const nd of Object.values(net.nodes)) await nd.accept(x1);
  const fork = await others[1].accept(x2); ldr.behaviour.equivocate = false;
  ok(fork.fork && others[1].alarms.some((a) => a.type === "fork" && a.equivocators.includes(ldr.id) && a.height === h0), "equivocation is detected with proof: the double-signing node is named");
  // two colluding nodes rewrite history: the honest third node and any earlier receipt detect it
  const firstRep = L.find(rp.id), rcpt = await LG.receipt(firstRep.block, rp.id);
  const fake = JSON.parse(JSON.stringify(net.nodes.nA.blocks.slice(0, firstRep.block.height + 1)));
  const fb2 = fake[fake.length - 1]; fb2.records = fb2.records.filter((r) => r.id !== rp.id);
  fb2.merkleRoot = await LG.merkleRoot(fb2.records.map((r) => r.id)); fb2.hash = await LG.blockHash(fb2);
  fb2.endorsements = [];
  for (const nd of [net.nodes.nA, net.nodes.nB]) fb2.endorsements.push({ node: nd.id, sig: await PV.sign(net.nodeKeys[nd.id].priv, LG.endorsePart(fb2.chainId, fb2.height, fb2.hash)) });
  ok((await LG.checkReceipt(rcpt, net.nodePubs())).ok, "the original receipt still checks");
  ok(fb2.hash !== rcpt.hash, "two colluding nodes can make a validly endorsed different block (not prevented)...");
  ok(!(await net.nodes.nC.accept(fb2)).ok, "...but the honest node refuses it as a conflict and the receipt holder sees a different block hash");
  // key rotation
  const nk = await PV.newKeyPair();
  ok((await L._one(await net.record("ROTATE_KEY", "HB", { node: "nB", endorsePub: nk.pub }, "AU"))).ok, "node nB's key is rotated by two organisations");
  net.nodes.nB.key = nk.priv; net.nodeKeys.nB = nk;
  ok((await L.access("HA", t2, "care", "image")).ok, "blocks after rotation are endorsed with the new key");
  const vr = await LG.verifyChain(net.nodes.nA.blocks, net.genesis.hash);
  ok(vr.ok, "the whole chain, across the key change, verifies");

  console.log(`test_ledger.js: all ${n} checks passed`);
})().catch((e) => { console.error(e); process.exit(1); });
