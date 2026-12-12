/*
 * RadSentinel - export the Trust-Sentinel stage results as JSON.
 * Runs the very same agent code as the web app (js/knowledge.js and js/agents.js),
 * so the Colab notebook and the app always agree.
 * Usage: node tools/export_results.js [IN,UK,EU,US,INT] > results.json
 */
"use strict";
const path = require("path");
const K = require(path.join(__dirname, "../js/knowledge.js"));
global.TSKnowledge = K;
const A = require(path.join(__dirname, "../js/agents.js"));

const jur = (process.argv[2] || "IN,UK,EU,US,INT").split(",");
const out = { jurisdictions: jur, dimensions: K.DIMENSIONS, phases: K.PHASES, systems: [] };
for (const name of Object.keys(K.PROFILES)) {
  const o = A.orchestrate(A.normalise(K.PROFILES[name]), jur);
  out.systems.push({
    name,
    trust: o.trust.overall,
    accuracyDimension: o.trust.scores.find((s) => s.key === "A").score,
    ethics: o.ethics.overall,
    privacy: o.privacy.overall,
    dpia: o.privacy.dpia.need,
    ethicsPrinciples: o.ethics.principles.map((p) => ({ name: p.name, score: p.score, missing: p.missing })),
    privacyPrinciples: o.privacy.principles.map((p) => ({ name: p.name, score: p.score, missing: p.missing })),
    aiThreatsHigh: o.sec.threats.filter((t) => t.colour === "red").map((t) => t.name),
    cyberTop: o.cyber.threats.slice(0, 3).map((t) => `${t.name} (${t.level})`),
    risksToReduce: o.risk.rows.filter((r) => r.score >= 10).length,
    vPhases: o.vm.phases.map((p) => ({ id: p.id, name: p.name, score: p.score })),
    vGrid: o.vm.grid,
    weakestPhase: o.vm.weakest.name,
    topActions: o.plan.slice(0, 5).map((a) => a.text),
  });
}
process.stdout.write(JSON.stringify(out, null, 2));
