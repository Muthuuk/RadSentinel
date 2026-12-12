/*
 * RadSentinel - export the radiology agents' results as JSON, for the Colab notebook.
 * Runs the very same code as the web app (js/radiology.js), so the notebook and the app always agree.
 * Usage: node tools/export_radiology.js [threshold] > radiology.json
 */
"use strict";
const fs = require("fs");
const path = require("path");
global.TSKnowledge = require(path.join(__dirname, "../js/knowledge.js"));
global.TSAgents = require(path.join(__dirname, "../js/agents.js"));
const R = require(path.join(__dirname, "../js/radiology.js"));
const S = require(path.join(__dirname, "../js/rad_samples.js"));

const threshold = Number(process.argv[2] || 0.5);
const reports = Object.entries(S.REPORTS).map(([name, x]) => {
  const r = R.checkReport(x.text, x.ctx);
  const c = R.compareAI(R.parseAI(x.ai), r);
  return { name, verdict: r.verdict, score: r.score, communicate: r.communicate.tier,
    issues: r.issues.map((i) => ({ level: i.sev, rule: i.rule, problem: i.title })),
    ai: { verdict: c.verdict, counts: c.counts } };
});
const rows = R.parseCases(fs.readFileSync(path.join(__dirname, "../data/sample_radiology_cases.csv"), "utf8"));
const a = R.accuracyMonitor(rows, { threshold });
const out = { threshold, reports, accuracy: { n: a.n, overall: a.overall, auc: a.auc, ece: a.calibration.ece, brier: a.calibration.brier,
  gates: a.gates.map((g) => ({ gate: g.name, pass: g.pass, note: g.note })), flaggedGroups: a.flaggedGroups.map((g) => ({ group: g.group, value: g.value, sensitivity: g.sensitivity })),
  drift: a.drift && { baseline: a.drift.baseline, recent: a.drift.recent, alarm: a.drift.alarm }, deferral: a.deferral, suggested: a.suggested, verdict: a.verdict } };
process.stdout.write(JSON.stringify(out, null, 2));
