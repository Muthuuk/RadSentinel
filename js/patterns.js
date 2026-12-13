/* patterns.js - stages I3 and I4 of RadSentinel v2.0: pattern intelligence and the safe-abstention decision.
 *
 *   evaluate(findings, rules, ctx)   known combinations (Table 3 of the design), the relationship inside each (same side,
 *                                    both sides) and the two "unexpected pattern" checks (P7 unexplained, P8 unclassified)
 *   decide(input)                    the I4 decision: abstain (no draft; case passed to the radiologist) or continue
 *
 * Rules live in data/imaging/pattern_rules.json as plain data, so radiologists can read and change them. Every pattern
 * returned lists the findings, scores and sides that produced it. Patterns are prompts for review, never diagnoses.
 * Works in the browser (window.RadPatterns) and in Node for tests (module.exports).
 */
(function (global) {
  "use strict";

  const byLabel = (fs) => Object.fromEntries(fs.map((f) => [f.label, f]));
  const likely = (f) => f && f.band === "likely";
  const sideOf = (f) => (f && (f.side === "right" || f.side === "left") ? f.side : null);

  /** Checks one known-combination rule. Returns { matched, nearMiss, evidence, relation } */
  function checkRule(rule, F) {
    // each entry of rule.all is a group: at least one finding in the group must be likely
    const picks = rule.all.map((g) => g.map((l) => F[l]).filter(likely).sort((a, b) => b.p - a.p)[0] || null);
    if (picks.some((p) => !p)) return { matched: false };
    const ev = picks.slice();
    let relation = "not required", nearMiss = null;
    if (rule.relation === "same_side") {
      const s = picks.map(sideOf);
      if (s.every(Boolean) && new Set(s).size === 1) relation = `same side (${s[0]})`;
      else if (s.every(Boolean)) return { matched: false, nearMiss: `${rule.name}: the findings are likely but on different sides (${picks.map((p) => `${p.word} ${sideOf(p)}`).join(", ")}), so the rule does not apply.` };
      else relation = "side uncertain for at least one finding: relationship not confirmed";
    }
    if (rule.optional) {
      rule.optional.forEach((l) => {
        const o = F[l];
        if (likely(o)) {
          ev.push(o);
          if (rule.relation === "same_side_optional") {
            const a = sideOf(picks[0]), b = sideOf(o);
            relation = a && b ? (a === b ? `${o.word} on the same side (${a})` : `${o.word} on the other side (${b})`) : `${o.word} present; sides not confirmed`;
          }
        }
      });
    }
    if (rule.strengthen && rule.strengthen.bilateral) {
      const f = F[rule.strengthen.bilateral];
      if (likely(f) && f.side === "uncertain") relation = `${f.word} may be on both sides (heat spread across the chest)`;
    }
    return { matched: true, evidence: ev, relation, nearMiss };
  }

  /**
   * findings: output of RadImagingModel.findings; rules: pattern_rules.json; ctx: { normalDistance:{score,threshold} }.
   * Returns { patterns:[...], nearMisses:[...], unexpected:[...], explained:Set }
   */
  function evaluate(findings, rules, ctx) {
    ctx = ctx || {};
    const F = byLabel(findings), patterns = [], nearMisses = [], explained = new Set();
    rules.rules.forEach((r) => {
      const res = checkRule(r, F);
      if (res.matched) {
        patterns.push({ id: r.id, name: r.name, priority: r.priority, why: r.why, prompt: r.prompt, relation: res.relation,
          evidence: res.evidence.map((f) => ({ label: f.label, word: f.word, p: f.p, band: f.band, side: f.side, zone: f.zone })) });
        res.evidence.forEach((f) => explained.add(f.label));
      } else if (res.nearMiss) nearMisses.push(res.nearMiss);
    });
    // Airspace findings (consolidation, pneumonia, opacity, infiltration) usually fire together: count them as one.
    const air = new Set(rules.airspace_group || []);
    if (patterns.some((p) => p.id === "P2")) air.forEach((l) => explained.add(l));
    const unexplained = findings.filter((f) => likely(f) && !explained.has(f.label));
    const units = new Map();
    unexplained.forEach((f) => units.set(air.has(f.label) ? "airspace" : f.label, f));
    const families = new Set(unexplained.map((f) => f.family));
    const unexpected = [];
    const u7 = rules.unexpected.P7;
    if (units.size >= u7.min_likely && families.size >= u7.min_families)
      unexpected.push({ id: "P7", name: u7.name, priority: u7.priority, why: u7.why, evidence: unexplained.map((f) => ({ label: f.label, word: f.word, p: f.p, band: f.band, side: f.side })) });
    const u8 = rules.unexpected.P8, nd = ctx.normalDistance;
    if (!findings.some(likely) && nd && nd.score > nd.threshold)
      unexpected.push({ id: "P8", name: u8.name, priority: u8.priority, why: u8.why, evidence: [], distance: nd });
    return { patterns, nearMisses, unexpected, explained };
  }

  /**
   * The I4 decision. input = { quality:[checks], novelty:{score,threshold}, pattern:{unexpected}, findings, thresholds }
   * Abstain when: any quality or header warning; the image is unfamiliar (novelty above the library's 99th percentile);
   * an unexpected pattern (P7 or P8); or two or more critical findings are uncertain. Abstaining means no draft report.
   */
  function decide(input) {
    const reasons = [];
    const warns = (input.quality || []).filter((q) => q.status === "warn");
    if (warns.length) reasons.push(`Image check warning${warns.length > 1 ? "s" : ""}: ${warns.map((w) => w.title.toLowerCase()).join(", ")}.`);
    const n = input.novelty;
    if (n && n.score > n.threshold) reasons.push(`The image is unfamiliar: its novelty score ${n.score.toFixed(3)} is above the threshold ${n.threshold.toFixed(3)} (more unusual than 99% of the reference cases).`);
    ((input.pattern && input.pattern.unexpected) || []).forEach((u) => reasons.push(`${u.name}: ${u.why}`));
    const need = (input.thresholds && input.thresholds.abstain && input.thresholds.abstain.critical_uncertain_count) || 2;
    const cu = (input.findings || []).filter((f) => f.critical && f.band === "uncertain");
    if (cu.length >= need) reasons.push(`${cu.length} critical findings are uncertain (${cu.map((f) => f.word).join(", ")}): the AI cannot safely say whether they are there.`);
    return { abstain: reasons.length > 0, reasons };
  }

  const api = { evaluate, decide, checkRule };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.RadPatterns = api;
})(typeof window !== "undefined" ? window : globalThis);
