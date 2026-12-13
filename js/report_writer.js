/* report_writer.js - stage I6 of RadSentinel v2.0: the evidence-linked draft report, its editing and export.
 *
 *   draft(input, tpl)        builds the draft from fixed, reviewed sentences (data/imaging/report_templates.json).
 *                            Every sentence carries its evidence (finding, score, band, side, zone, pattern).
 *                            Likely findings are stated; uncertain ones are hedged; findings the AI did not identify are
 *                            written as "not identified by the AI" - never "no ..." - because a low score is not proof.
 *   toText(sections, tpl)    plain report text with standard headings (what R1 and R2 read)
 *   criticalsToConfirm(fs)   the critical findings the radiologist must mark present or absent before sign-off
 *   diff(draft, final)       which fields the radiologist changed (feeds the R5 discrepancy log)
 *   toFHIR(signed)           a structure shaped like an HL7 FHIR DiagnosticReport, saved locally (never sent)
 *
 * Works in the browser (window.RadReportWriter) and in Node for tests (module.exports).
 */
(function (global) {
  "use strict";
  const fill = (s, o) => String(s).replace(/\{(\w+)\}/g, (_, k) => (o[k] != null ? o[k] : ""));
  const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);
  const pct = (p) => p.toFixed(2);
  const PLEURAL = new Set(["Effusion", "Pneumothorax", "Pleural_Thickening", "Fracture"]);

  function where(f, tpl) {
    if (!f.side || f.side === "midline") return "";
    const s = (PLEURAL.has(f.label) ? tpl.pleural_sides : tpl.sides)[f.side] || "";
    const z = f.side !== "uncertain" && !PLEURAL.has(f.label) ? tpl.zones[f.zone] || "" : "";
    return s + z;
  }

  /**
   * input = { findings, pattern:{patterns}, prior:{ok, rows}, view, model, indication }
   * Returns { banner, sections:{exam, indication, technique, comparison, findings[], impression[], recommendations[]}, sentences:{id: evidence} }
   */
  function draft(input, tpl) {
    const F = input.findings, sentences = {}; let n = 0;
    const S = (text, ev) => { const id = "s" + ++n; sentences[id] = ev; return { id, text }; };
    const likely = F.filter((f) => f.band === "likely"), unc = F.filter((f) => f.band === "uncertain");
    const findings = [], impression = [], recs = [];
    likely.forEach((f) => findings.push(S(fill(tpl.likely, { Word: cap(f.word), where: where(f, tpl), p: pct(f.p) }), { kind: "finding", label: f.label, p: f.p, band: f.band, side: f.side, zone: f.zone, sideConf: f.sideConf, zoneConf: f.zoneConf })));
    // Uncertain findings: critical ones, and any scoring clearly above the operating point, get their own hedged line;
    // the rest (borderline, just above the operating point) share one hedged line so the draft stays readable.
    const border = tpl.borderline_below || 0.55;
    // (a possible nodule always gets its own line, because it needs follow-up advice)
    const own = (f) => f.critical || f.label === "Nodule" || f.p >= border;
    const uncOwn = unc.filter(own), uncBorder = unc.filter((f) => !own(f));
    uncOwn.forEach((f) => findings.push(S(fill(tpl.uncertain, { word: f.word, where: where(f, tpl), p: pct(f.p) }), { kind: "finding", label: f.label, p: f.p, band: f.band, side: f.side, zone: f.zone })));
    if (uncBorder.length) findings.push(S(fill(tpl.borderline, { list: uncBorder.map((f) => "possible " + f.word + where(f, tpl)).join("; ") }), { kind: "borderline", labels: uncBorder.map((f) => ({ label: f.label, p: f.p, side: f.side, zone: f.zone })) }));
    F.filter((f) => f.critical && f.band === "not_identified").forEach((f) => findings.push(S(fill(tpl.not_identified_critical, { Word: cap(f.word) }), { kind: "not_identified", label: f.label, p: f.p, band: f.band })));
    findings.push(S(tpl.not_identified_rest, { kind: "note" }));
    if (input.prior && input.prior.ok) input.prior.rows.filter((r) => r.status !== "stable").forEach((r) => {
      const f = F.find((x) => x.label === r.label);
      findings.push(S(fill(tpl.prior_line, { word: f ? f.word : r.label, status: r.status, before: pct(r.before), now: pct(r.now) }), { kind: "prior", label: r.label, before: r.before, now: r.now, status: r.status }));
    });
    // impression: patterns first, then likely findings, then hedged critical findings
    ((input.pattern && input.pattern.patterns) || []).forEach((p) => impression.push(S(fill(tpl.pattern, { name: p.name.toLowerCase(), evidence: p.evidence.map((e) => e.word).join(" with "), prompt: p.prompt }), { kind: "pattern", id: p.id, relation: p.relation, evidence: p.evidence })));
    likely.forEach((f) => impression.push(S(fill(tpl.impression_likely, { Word: cap(f.word), where: where(f, tpl) }), { kind: "finding", label: f.label, p: f.p, band: f.band, side: f.side })));
    const uncImp = unc.filter((f) => f.critical || f.label === "Nodule");
    uncImp.forEach((f) => impression.push(S(fill(f.critical ? tpl.impression_uncertain_critical : tpl.impression_uncertain, { word: f.word, where: where(f, tpl) }), { kind: "finding", label: f.label, p: f.p, band: f.band, side: f.side })));
    if (!likely.length) impression.push(S(tpl.impression_none_likely, { kind: "note" }));
    // recommendations
    const shown = [...likely, ...uncImp];
    shown.filter((f) => ["Pneumothorax", "Fracture", "Enlarged Cardiomediastinum"].includes(f.label)).forEach((f) => recs.push(S(fill(tpl.rec_critical, { word: f.word }), { kind: "recommendation", label: f.label })));
    shown.filter((f) => ["Mass", "Lung Lesion"].includes(f.label)).forEach((f) => recs.push(S(fill(tpl.rec_unexpected, { word: f.word }), { kind: "recommendation", label: f.label })));
    if (shown.some((f) => f.label === "Nodule")) recs.push(S(tpl.rec_nodule, { kind: "recommendation", label: "Nodule" }));
    recs.push(S(tpl.rec_default, { kind: "note" }));
    return {
      banner: tpl.banner, templateVersion: tpl.version,
      sections: {
        exam: fill(tpl.exam, { view: input.view || "frontal" }), indication: input.indication || "Not provided.",
        technique: fill(tpl.technique, { model: input.model || "TorchXRayVision DenseNet-121" }),
        comparison: input.prior && input.prior.ok ? tpl.comparison_prior : tpl.comparison_none,
        findings, impression, recommendations: recs,
      },
      sentences,
    };
  }

  /** Editable plain-text fields from a draft (what the radiologist edits). */
  function fields(d) {
    const j = (a) => a.map((s) => s.text).join("\n");
    return { findings: j(d.sections.findings), impression: j(d.sections.impression), recommendations: j(d.sections.recommendations) };
  }

  /** Full report text with standard headings. f = { findings, impression, recommendations } strings. */
  function toText(d, f, opts) {
    opts = opts || {};
    f = f || fields(d);
    const s = d.sections;
    return [opts.final ? null : d.banner, `EXAMINATION: ${s.exam}`, `CLINICAL INDICATION: ${s.indication}`, `TECHNIQUE: ${s.technique}`, `COMPARISON: ${s.comparison.replace(/^Comparison:\s*/i, "")}`,
      "", "FINDINGS:", f.findings, "", "IMPRESSION:", f.impression, "", "RECOMMENDATION:", f.recommendations].filter((x) => x !== null).join("\n");
  }

  /** The critical findings the radiologist must positively confirm (present or absent) before sign-off. */
  function criticalsToConfirm(findings) { return findings.filter((f) => f.critical).map((f) => ({ label: f.label, name: f.name, word: f.word, p: f.p, band: f.band })); }

  /** Compares the draft fields with the final fields. Returns { changed:[field], unchanged:boolean } */
  function diff(draftFields, finalFields) {
    const norm = (s) => String(s || "").replace(/\s+/g, " ").trim();
    const changed = ["findings", "impression", "recommendations"].filter((k) => norm(draftFields[k]) !== norm(finalFields[k]));
    return { changed, unchanged: changed.length === 0 };
  }

  /**
   * A DiagnosticReport-shaped object (HL7 FHIR R4), for local download only. No patient identifiers are included.
   * signed = { status, text, conclusion, radiologist, time, versions, imageHash, aiAssisted }
   */
  function toFHIR(signed) {
    const b64 = typeof btoa === "function" ? btoa(unescape(encodeURIComponent(signed.text))) : Buffer.from(signed.text, "utf8").toString("base64");
    return {
      resourceType: "DiagnosticReport",
      status: signed.status || "final",
      category: [{ coding: [{ system: "http://terminology.hl7.org/CodeSystem/v2-0074", code: "RAD", display: "Radiology" }] }],
      code: { coding: [{ system: "http://loinc.org", code: "36554-4", display: "XR Chest Single view" }], text: "Chest X-ray, single frontal view" },
      subject: { display: "De-identified research case (no patient identifiers)" },
      issued: signed.time,
      performer: [{ display: signed.radiologist }],
      conclusion: signed.conclusion,
      presentedForm: [{ contentType: "text/plain; charset=utf-8", data: b64, title: "Signed report" }],
      extension: [
        { url: "https://github.com/Muthuuk/RadSentinel/ai-assistance", valueString: signed.aiAssisted || "AI-drafted, edited and signed by a radiologist" },
        { url: "https://github.com/Muthuuk/RadSentinel/artefact-versions", valueString: signed.versions || "" },
        { url: "https://github.com/Muthuuk/RadSentinel/image-sha256", valueString: signed.imageHash || "" },
      ],
      text: { status: "generated", div: "<div xmlns=\"http://www.w3.org/1999/xhtml\">Research and teaching use only. Not a medical record.</div>" },
    };
  }

  const api = { draft, fields, toText, criticalsToConfirm, diff, toFHIR, fill };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.RadReportWriter = api;
})(typeof window !== "undefined" ? window : globalThis);
