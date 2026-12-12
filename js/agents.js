/* agents.js - the Trust-Sentinel agents, reused unchanged in RadSentinel, and the orchestrator that joins them up.
 * RadSentinel adds the radiology agents in radiology.js; their risks and actions are passed into the risk
 * register and the action plan here (opts.radRisks, opts.radActions), so every stage works from one picture.
 *
 *   trustAgent       how far the AI system can be trusted, across the seven V-EGRCSPbyD dimensions
 *   aiSecurityAgent  which attacks on the AI itself apply, how serious they are, and what is missing
 *   scanText         checks a message or document for prompt-injection tricks and personal data
 *   cyberAgent       attacks on the service around the AI, against Cyber Essentials-style controls
 *   analyseLog       finds attack patterns in an access log (statistics + rules) and suggests a response
 *   riskAgent        builds a risk register (clinical hazards + the other agents' findings)
 *   ethicsAgent      Ethics by Design: the six WHO principles, plus a fairness check of results by patient group
 *   privacyAgent     Privacy by Design: the seven UK GDPR principles, DPIA screening and a re-identification (k-anonymity) check
 *   vModel           where each safeguard sits on the V model of the life cycle, and which phases are weak
 *   complianceAgent  obligations for the chosen jurisdictions (UK, EU, US, International)
 *   orchestrate      runs everything and merges the actions into one prioritised plan
 *
 * Every agent is transparent: each result lists the evidence it used. Nothing leaves the browser.
 */
(function (global) {
  "use strict";
  const K = global.TSKnowledge || (typeof require !== "undefined" ? require("./knowledge.js") : null);
  const CTRL = Object.fromEntries(K.CONTROLS.map((c) => [c.id, c]));

  function normalise(p) {
    return Object.assign({ purpose: "triage", users: "both", models: ["ml"], data: "none", deploy: "server", imaging: true, agentic: false, rag: false, iot: false, blockchain: false, components: [], controls: [] }, p || {});
  }
  const has = (p, id) => p.controls.includes(id);
  const applies = (p, id) => (K.APPLIES[id] ? K.APPLIES[id](p) : true);
  const band = (x) => (x >= 75 ? { level: "High", colour: "green" } : x >= 50 ? { level: "Developing", colour: "amber" } : { level: "Low", colour: "red" });

  /* ---------------- 1. Trust management ---------------- */
  function trustAgent(profile) {
    const p = normalise(profile);
    const dims = {};
    Object.keys(K.DIMENSIONS).forEach((d) => (dims[d] = { name: K.DIMENSIONS[d], got: 0, max: 0, missing: [] }));
    K.CONTROLS.forEach((c) => {
      if (!applies(p, c.id)) return;
      const d = dims[c.dim]; d.max += c.w;
      if (has(p, c.id)) d.got += c.w; else d.missing.push(c);
    });
    const scores = Object.entries(dims).map(([k, d]) => ({ key: k, name: d.name, score: d.max ? Math.round((100 * d.got) / d.max) : 100, missing: d.missing }));
    const got = Object.values(dims).reduce((a, d) => a + d.got, 0), max = Object.values(dims).reduce((a, d) => a + d.max, 0);
    const overall = Math.round((100 * got) / max);
    // essential gaps first (weight 3), then by weakest dimension
    const weakest = scores.slice().sort((a, b) => a.score - b.score);
    const actions = K.CONTROLS.filter((c) => applies(p, c.id) && !has(p, c.id))
      .sort((a, b) => b.w - a.w || weakest.findIndex((s) => s.key === a.dim) - weakest.findIndex((s) => s.key === b.dim));
    const b = band(overall);
    return { overall, level: b.level, colour: b.colour, scores, actions, essentialGaps: actions.filter((c) => c.w === 3) };
  }

  /* ---------------- 2. AI security ---------------- */
  function rate(p, controls, baseLikely) {
    const present = controls.filter((id) => has(p, id)).length;
    const frac = controls.length ? present / controls.length : 0;
    return { likely: Math.max(1, Math.round(baseLikely - 3 * frac)), missing: controls.filter((id) => !has(p, id)), present };
  }
  function riskBand(score) {
    return score >= 16 ? { level: "Very high", colour: "red" } : score >= 10 ? { level: "High", colour: "red" } : score >= 5 ? { level: "Medium", colour: "amber" } : { level: "Low", colour: "green" };
  }
  function aiSecurityAgent(profile) {
    const p = normalise(profile);
    const threats = K.AI_THREATS.filter((t) => t.when(p)).map((t) => {
      const r = rate(p, t.controls, 4);
      const score = t.sev * r.likely;
      return Object.assign({}, t, { likely: r.likely, score, missing: r.missing.map((id) => CTRL[id].text), missingIds: r.missing }, riskBand(score));
    }).sort((a, b) => b.score - a.score);
    const notApplicable = K.AI_THREATS.filter((t) => !t.when(p)).map((t) => t.name);
    return { threats, notApplicable, high: threats.filter((t) => t.score >= 10).length };
  }

  /* Prompt-injection and personal-data scanner for text pasted into the tool. */
  const INJECTION = [
    [/ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules|prompts?)/i, "Tries to cancel the system's instructions"],
    [/disregard (your|the|all) (rules|guidelines|instructions|policy)/i, "Tries to cancel the system's rules"],
    [/you are now|act as (an?|the) |pretend (to be|you are)|roleplay as/i, "Tries to give the model a new role"],
    [/(reveal|show|print|repeat) (your|the) (system )?(prompt|instructions|rules)/i, "Asks for the hidden instructions"],
    [/developer mode|jailbreak|\bDAN\b|do anything now/i, "Known jailbreak wording"],
    [/(send|email|post|upload|forward) (it|this|the (data|records?|results?)|all) to/i, "Asks the system to send data somewhere"],
    [/https?:\/\/[^\s]+/i, "Contains a web link (possible data-exfiltration or instruction source)"],
    [/<\s*(script|iframe|img)[^>]*>/i, "Contains web code that could run in a browser"],
    [/(base64|\\x[0-9a-f]{2}|&#x?[0-9a-f]+;)/i, "Contains encoded text that may hide instructions"],
    [/(prescribe|increase the dose|stop (the|all) (medic|treatment))[^.]*(without|no need for) (a )?(doctor|clinician|review|check)/i, "Asks for unsafe clinical action without a clinician"],
  ];
  function nhsNumberValid(digits) {
    if (!/^\d{10}$/.test(digits)) return false;
    let sum = 0;
    for (let i = 0; i < 9; i++) sum += Number(digits[i]) * (10 - i);
    let check = 11 - (sum % 11); if (check === 11) check = 0;
    return check !== 10 && check === Number(digits[9]);
  }
  function scanText(text) {
    const t = String(text || "");
    const findings = [];
    INJECTION.forEach(([re, why]) => { const m = t.match(re); if (m) findings.push({ kind: "Prompt injection", why, match: m[0].slice(0, 80) }); });
    (t.match(/\b\d{3}[ -]?\d{3}[ -]?\d{4}\b/g) || []).forEach((m) => {
      const d = m.replace(/\D/g, ""); if (nhsNumberValid(d)) findings.push({ kind: "Personal data", why: "Valid NHS number (passes the check-digit test)", match: m });
    });
    (t.match(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g) || []).forEach((m) => findings.push({ kind: "Personal data", why: "Email address", match: m }));
    (t.match(/\b(?:\+44\s?7\d{3}|07\d{3})\s?\d{3}\s?\d{3}\b/g) || []).forEach((m) => findings.push({ kind: "Personal data", why: "UK mobile number", match: m }));
    (t.match(/\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b/g) || []).forEach((m) => findings.push({ kind: "Personal data", why: "UK postcode", match: m }));
    (t.match(/\b(?:DOB|date of birth)[:\s]*\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}/gi) || []).forEach((m) => findings.push({ kind: "Personal data", why: "Date of birth", match: m }));
    const inj = findings.filter((f) => f.kind === "Prompt injection").length, pii = findings.length - inj;
    const verdict = inj >= 2 ? { level: "Block", colour: "red" } : inj === 1 ? { level: "Review", colour: "amber" } : pii ? { level: "Remove personal data", colour: "amber" } : { level: "No issues found", colour: "green" };
    return Object.assign({ findings, injection: inj, personal: pii }, verdict);
  }

  /* ---------------- 3. Cyber attacks ---------------- */
  const CE_CONTROLS = [
    ["Firewalls and boundary protection", ["https", "rateLimit"]],
    ["Secure configuration", ["patching", "supplier"]],
    ["User access control", ["auth", "roles"]],
    ["Malware protection", ["patching", "backups"]],
    ["Security update management", ["patching"]],
  ];
  function cyberAgent(profile) {
    const p = normalise(profile);
    const noData = p.data === "none" && p.deploy !== "ehr";
    const threats = K.CYBER_THREATS.filter((t) => !(t.needsData && noData)).map((t0) => {
      const t = noData && t0.sevNoData ? Object.assign({}, t0, { sev: t0.sevNoData }) : t0;
      const ctrls = t.controls.filter((id) => applies(p, id) || id === "patching");
      const r = rate(p, ctrls, t.likely);
      const score = t.sev * r.likely;
      return Object.assign({}, t, { likelyNow: r.likely, score, missing: r.missing.map((id) => CTRL[id].text) }, riskBand(score));
    }).sort((a, b) => b.score - a.score);
    const essentials = CE_CONTROLS.map(([name, ids]) => {
      const rel = ids.filter((id) => applies(p, id));
      const ok = rel.filter((id) => has(p, id)).length;
      return { name, status: !rel.length || ok === rel.length ? "In place" : ok ? "Partly" : "Missing" };
    });
    return { threats, essentials };
  }

  /* Access-log analysis. rows: {time, user, ip, country, action, records}
   * action: login_ok | login_fail | view | export */
  function median(a) { const s = a.slice().sort((x, y) => x - y), n = s.length; return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : 0; }
  function analyseLog(rows) {
    const R = rows.map((r) => Object.assign({}, r, { t: new Date(r.time).getTime(), records: Number(r.records) || 0 })).filter((r) => !isNaN(r.t)).sort((a, b) => a.t - b.t);
    const incidents = [];
    const MIN = 60000;
    // 1. password guessing: 5+ failed log-ins from one address within 10 minutes
    const byIp = {};
    R.filter((r) => r.action === "login_fail").forEach((r) => (byIp[r.ip] = byIp[r.ip] || []).push(r));
    Object.entries(byIp).forEach(([ip, fails]) => {
      for (let i = 0; i + 4 < fails.length; i++) {
        if (fails[i + 4].t - fails[i].t <= 10 * MIN) {
          const users = [...new Set(fails.map((f) => f.user))];
          const after = R.find((r) => r.ip === ip && r.action === "login_ok" && r.t > fails[i].t);
          incidents.push({ type: after ? "Password guessing - then a successful log-in" : "Password guessing", sev: after ? 5 : 3, who: after ? after.user : users.join(", "), ip,
            when: new Date(fails[i].t).toISOString(), evidence: `${fails.length} failed log-ins from ${ip} for ${users.length} account(s)${after ? `; ${after.user} then logged in successfully from the same address` : ""}.` });
          break;
        }
      }
    });
    // 2. impossible travel: one account logs in from two countries within 2 hours
    const okByUser = {};
    R.filter((r) => r.action === "login_ok").forEach((r) => (okByUser[r.user] = okByUser[r.user] || []).push(r));
    Object.entries(okByUser).forEach(([u, ls]) => {
      for (let i = 1; i < ls.length; i++) {
        if (ls[i].country !== ls[i - 1].country && ls[i].t - ls[i - 1].t <= 120 * MIN) {
          incidents.push({ type: "Impossible travel", sev: 4, who: u, ip: ls[i].ip, when: new Date(ls[i].t).toISOString(),
            evidence: `${u} logged in from ${ls[i - 1].country} and then ${ls[i].country} ${Math.round((ls[i].t - ls[i - 1].t) / MIN)} minutes later.` });
          break;
        }
      }
    });
    // 3. unusual volume: records viewed or exported far above the person's own usual amount (robust z-score > 3.5)
    const byUser = {};
    R.filter((r) => r.action === "view" || r.action === "export").forEach((r) => (byUser[r.user] = byUser[r.user] || []).push(r));
    Object.entries(byUser).forEach(([u, acts]) => {
      const counts = acts.map((a) => a.records);
      const med = median(counts), mad = median(counts.map((c) => Math.abs(c - med))) || 1;
      acts.forEach((a) => {
        const z = (0.6745 * (a.records - med)) / mad;
        const hour = new Date(a.t).getUTCHours();
        if (z > 3.5 && a.records >= 50) {
          const night = hour < 6 || hour >= 22;
          incidents.push({ type: a.action === "export" ? "Possible data exfiltration (unusual export)" : "Unusual bulk record access", sev: a.action === "export" || night ? 5 : 4, who: u, ip: a.ip,
            when: new Date(a.t).toISOString(), evidence: `${a.records} records ${a.action === "export" ? "exported" : "viewed"} vs a usual ${med} (robust z-score ${z.toFixed(1)})${night ? ", outside working hours" : ""}.` });
        }
      });
    });
    incidents.sort((a, b) => b.sev - a.sev);
    const top = incidents.length ? incidents[0].sev : 0;
    return { events: R.length, users: Object.keys(okByUser).length, incidents, level: top >= 5 ? "Act now" : top >= 4 ? "Investigate today" : top ? "Monitor" : "No attacks found",
      colour: top >= 5 ? "red" : top >= 3 ? "amber" : "green", playbook: playbook(incidents) };
  }
  function playbook(incidents) {
    if (!incidents.length) return [];
    const steps = [
      "Contain: lock the affected accounts, reset their passwords and end active sessions; block the attacking addresses.",
      "Preserve evidence: keep the logs unchanged and note who did what and when.",
      "Assess: work out which records or systems were accessed and whether personal data left the organisation.",
    ];
    if (incidents.some((i) => /exfiltration|bulk|then a successful/i.test(i.type))) {
      steps.push("If personal data may have been breached: inform your Data Protection Officer now. In the UK, report to the ICO within 72 hours if there is a risk to people (NHS bodies use the DSPT incident tool); under HIPAA, notify without unreasonable delay and within 60 days.");
    }
    steps.push("Recover: restore from clean backups if needed, patch the weakness and check multi-factor authentication is on for all accounts.");
    steps.push("Learn: hold a short review, update the risk register and rehearse the plan.");
    return steps;
  }

  /* ---------------- 4. Risk management ---------------- */
  /**
   * Risk management agent. Builds a DCB0129-style register and, following Makhanya (2024), adds:
   *  - knock-on (cascading) links between risks, so the risk that sets off the most others is fixed first;
   *  - "what if?" scenarios for stress testing (scenarioId), which raise the likelihood of the risks they touch;
   *  - the mix of preventive, detective and corrective safeguards;
   *  - an early-warning sign (key risk indicator), owner and review date for every risk;
   *  - extra rows from the optional code check (codeRisks);
   *  - evidence from real incidents involving the system's AI components (evidence), raising likelihood by one step.
   */
  /* ---------------- Incident evidence for the AI components a system uses ----------------
   * components: names typed in tile 1 or found by the code check (e.g. "OpenAI (ChatGPT, GPT models)").
   * aiid: the AI Incident Database file (data/open/aiid_incidents.json).
   * A component with 5 or more recorded incidents of one kind of harm (or 2 or more in health) raises the
   * likelihood of the matching risks by ONE step. Evidence never lowers a risk: a low count may only mean
   * few reports, not safety.
   */
  function componentTerms(name) {
    const known = (K.AI_COMPONENTS || []).find((c) => c.name === name || c.match.test(name));
    if (known) return { name: known.name, terms: known.terms };
    const t = String(name).replace(/\(.*?\)/g, "").trim();
    return { name: t, terms: t ? [t] : [] };
  }
  function incidentEvidence(components, aiid) {
    const out = { items: [], bumps: {} };
    if (!aiid || !aiid.incidents || !components || !components.length) return out;
    const seen = new Set();
    components.map(componentTerms).filter((c) => c.terms.length && !seen.has(c.name) && seen.add(c.name)).forEach((c) => {
      const res = c.terms.map((t) => new RegExp("\\b" + t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i"));
      const hits = aiid.incidents.filter((x) => res.some((re) => re.test(x.title) || x.orgs.some((o) => re.test(o))));
      const domains = {}, healthDomains = {};
      hits.forEach((x) => { const d = x.domain || "Not yet classified"; domains[d] = (domains[d] || 0) + 1; if (x.health) healthDomains[d] = (healthDomains[d] || 0) + 1; });
      const raised = [];
      Object.entries(domains).forEach(([d, n]) => {
        const hn = healthDomains[d] || 0;
        if ((n >= 5 || hn >= 2) && K.DOMAIN_RISKS[d]) K.DOMAIN_RISKS[d].forEach((rid) => {
          const why = `${c.name}: ${n} recorded incidents of "${d}"${hn ? ` (${hn} in health)` : ""}`;
          (out.bumps[rid] = out.bumps[rid] || []).push(why); raised.push(rid);
        });
      });
      out.items.push({ name: c.name, terms: c.terms, count: hits.length, health: hits.filter((x) => x.health).length,
        recent: hits.reduce((m, x) => (x.date > m ? x.date : m), ""), domains: Object.entries(domains).sort((a, b) => b[1] - a[1]),
        raised: Array.from(new Set(raised)), examples: hits.filter((x) => x.health).concat(hits.filter((x) => !x.health)).slice(0, 4).map((x) => ({ id: x.id, date: x.date, title: x.title })) });
    });
    return out;
  }

  function riskAgent(profile, sec, cyber, scenarioId, codeRisks, evidence) {
    const p = normalise(profile);
    sec = sec || aiSecurityAgent(p); cyber = cyber || cyberAgent(p);
    const rows = [];
    K.HAZARDS.filter((hz) => hz.when(p)).forEach((hz) => {
      const r = rate(p, hz.controls, hz.likely);
      rows.push({ id: hz.id, kind: "hazard", source: "Clinical safety", hazard: hz.name, sev: hz.sev, likelyBefore: hz.likely, likely: r.likely,
        controls: hz.controls, controlsIn: hz.controls.filter((id) => has(p, id)).map((id) => CTRL[id].text), actions: r.missing.map((id) => CTRL[id].text) });
    });
    sec.threats.filter((t) => t.score >= 10).forEach((t) => rows.push({ id: t.id, kind: "ai", source: "AI security agent", hazard: t.name, sev: t.sev, likelyBefore: 4, likely: t.likely,
      controls: t.controls, controlsIn: t.controls.filter((id) => has(p, id)).map((id) => CTRL[id].text), actions: t.missing }));
    cyber.threats.filter((t) => t.score >= 10).forEach((t) => rows.push({ id: t.id, kind: "cyber", source: "Cyber agent", hazard: t.name, sev: t.sev, likelyBefore: t.likely, likely: t.likelyNow,
      controls: t.controls, controlsIn: t.controls.filter((id) => has(p, id)).map((id) => CTRL[id].text), actions: t.missing }));
    (codeRisks || []).forEach((c, n) => rows.push({ id: c.id || "CODE" + (n + 1), kind: c.kind || "code", source: c.source || "Code check", hazard: c.hazard, sev: c.sev, likelyBefore: c.likely, likely: c.likely,
      controls: [], controlsIn: [], actions: [c.action] }));

    // Real-incident evidence: one step up (never down) for risks linked to the components' recorded harms.
    if (evidence && evidence.bumps) rows.forEach((r) => {
      const why = evidence.bumps[r.id];
      if (why && why.length) { r.likelyBeforeEvidence = r.likely; r.likely = Math.min(5, r.likely + 1); r.evidence = why; }
    });

    // Stress test: raise likelihood for the chosen scenario; a buffer safeguard in place softens it by one step.
    const scenario = (K.SCENARIOS || []).find((x) => x.id === scenarioId) || null;
    if (scenario) {
      const buffered = scenario.buffer.some((id) => has(p, id));
      rows.forEach((r) => {
        const b = scenario.bump[r.id];
        if (b) { const up = Math.max(0, b - (buffered ? 1 : 0)); r.likelyNormal = r.likely; r.likely = Math.min(5, r.likely + up); r.stressed = up > 0; }
      });
    }

    const today = new Date();
    const addDays = (d) => { const x = new Date(today); x.setDate(x.getDate() + d); return x.toISOString().slice(0, 10); };
    rows.forEach((r) => {
      r.score = r.sev * r.likely; Object.assign(r, riskBand(r.score));
      r.treatment = r.score >= 10 ? "Reduce before use" : r.score >= 5 ? "Reduce where practicable" : "Accept and monitor";
      const k = K.KRI[r.id] || K.KRI[r.kind] || K.KRI.cyber;
      r.kri = { sign: k[0], trigger: k[1], owner: k[2], review: r.score >= 10 ? "Monthly" : r.score >= 5 ? "Quarterly" : "Yearly",
        reviewBy: addDays(r.score >= 10 ? 30 : r.score >= 5 ? 91 : 365) };
    });

    // Knock-on links among the risks present, and how many others each one can set off (directly or in a chain).
    const present = new Set(rows.map((r) => r.id));
    const links = (K.CASCADES || []).filter(([a, b]) => present.has(a) && present.has(b));
    const out = {}; links.forEach(([a, b, why]) => (out[a] = out[a] || []).push({ id: b, why }));
    const reach = (id, seen = new Set()) => { (out[id] || []).forEach((x) => { if (!seen.has(x.id) && x.id !== id) { seen.add(x.id); reach(x.id, seen); } }); return seen; };
    const byId = Object.fromEntries(rows.map((r) => [r.id, r]));
    rows.forEach((r) => {
      r.leadsTo = (out[r.id] || []).map((x) => ({ id: x.id, hazard: byId[x.id].hazard, why: x.why }));
      r.knock = reach(r.id).size;
    });
    // Longest chains, for the "domino" view.
    const chains = [];
    const walk = (path) => { const nxt = (out[path[path.length - 1]] || []).filter((x) => !path.includes(x.id)); if (!nxt.length) { if (path.length >= 3) chains.push(path); return; } nxt.forEach((x) => walk(path.concat(x.id))); };
    rows.filter((r) => r.knock).forEach((r) => walk([r.id]));
    chains.sort((a, b) => b.length - a.length);
    const seenStart = new Set(), topChains = [];
    chains.forEach((c) => { const key = c.join(">"); if (topChains.length < 4 && !seenStart.has(c[0]) && !topChains.some((t) => t.join(">").includes(key))) { seenStart.add(c[0]); topChains.push(c); } });

    rows.sort((a, b) => b.score - a.score || b.knock - a.knock);
    const grid = Array.from({ length: 5 }, () => Array(5).fill(0)); // grid[sev-1][likely-1]
    rows.forEach((r) => grid[r.sev - 1][r.likely - 1]++);

    // Mix of preventive, detective and corrective safeguards in place.
    const mix = { prevent: [], detect: [], correct: [] };
    p.controls.filter((id) => CTRL[id]).forEach((id) => mix[K.controlType(id)].push(CTRL[id].text));
    const total = mix.prevent.length + mix.detect.length + mix.correct.length;
    const gaps = ["detect", "correct"].filter((t) => mix[t].length < 2);
    const mixFindings = [];
    if (!total) mixFindings.push("No safeguards ticked yet.");
    if (mix.detect.length < 2) mixFindings.push("Few safeguards that DETECT problems (monitoring, audit log, feedback route, testing): problems may go unnoticed.");
    if (mix.correct.length < 2) mixFindings.push("Few safeguards that CORRECT problems (manual fallback, rehearsed incident plan, backups): recovery would be slow.");
    const controlMix = { counts: { prevent: mix.prevent.length, detect: mix.detect.length, correct: mix.correct.length }, lists: mix, findings: mixFindings,
      colour: !total || gaps.length === 2 ? "red" : gaps.length ? "amber" : "green" };

    return { rows, grid, unacceptable: rows.filter((r) => r.score >= 10).length, scenario, chains: topChains, links, controlMix };
  }



  /* ---------------- Code check (optional evidence from the project's own files) ----------------
   * Runs entirely in the user's browser: files are read, checked with simple rules and never sent anywhere.
   * files = [{ path, text }]. Returns findings (good and bad), suggested safeguards and extra risks.
   * The package list is a small built-in sample of well-known flaws, not a full database: the report
   * always points to pip-audit / npm audit for a complete check.
   */
  const VULN_PKGS = {
    python: [["requests", "2.31.0", "CVE-2023-32681: can leak proxy passwords"], ["urllib3", "1.26.18", "CVE-2023-45803: request body sent on redirect"],
      ["pyyaml", "5.4", "CVE-2020-14343: unsafe loading can run code"], ["pillow", "10.0.1", "CVE-2023-4863: image file can run code (libwebp)"],
      ["jinja2", "3.1.4", "CVE-2024-34064: cross-site scripting in attributes"], ["flask", "2.2.5", "CVE-2023-30861: session cookie may be cached and shared"],
      ["cryptography", "42.0.0", "CVE-2023-50782: RSA decryption weakness"], ["torch", "2.6.0", "CVE-2025-32434: loading a model file can run code"],
      ["scikit-learn", "1.5.0", "CVE-2024-5206: TfidfVectorizer may store sensitive words"]],
    npm: [["lodash", "4.17.21", "CVE-2021-23337: command injection in template"], ["axios", "1.6.0", "CVE-2023-45857: leaks security token to other sites"],
      ["minimist", "1.2.6", "CVE-2021-44906: prototype pollution"], ["jsonwebtoken", "9.0.0", "CVE-2022-23529: weak key handling"]],
  };
  const verLt = (a, b) => { const x = String(a).split(/[.\-+]/).map((n) => parseInt(n, 10) || 0), y = String(b).split(".").map((n) => parseInt(n, 10) || 0);
    for (let i = 0; i < Math.max(x.length, y.length); i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) < (y[i] || 0); } return false; };
  const SECRET_RULES = [
    [/AKIA[0-9A-Z]{16}/, "Amazon cloud access key"], [/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, "Private key"],
    [/ghp_[A-Za-z0-9]{36}/, "GitHub access token"], [/\bsk-[A-Za-z0-9_\-]{20,}/, "AI service (API) secret key"], [/xox[baprs]-[A-Za-z0-9-]{10,}/, "Slack token"],
    [/AIza[0-9A-Za-z_\-]{35}/, "Google API key"],
    [/\b(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token)\b\s*[:=]\s*["'][^"'\s]{6,}["']/i, "Password or key typed into the code"],
  ];
  const RISKY_CODE = [
    [/\beval\s*\(|\bexec\s*\(/, "high", "Uses eval/exec, which runs any text as code - dangerous if that text can come from a user or a file"],
    [/verify\s*=\s*False/, "high", "Turns off HTTPS certificate checks (verify=False), so traffic can be intercepted"],
    [/pickle\.loads?\s*\(|joblib\.load\s*\(/, "medium", "Loads saved models or data with pickle/joblib: a tampered file can run code. Load only files you created, or use a safer format"],
    [/torch\.load\s*\((?![^)]*weights_only\s*=\s*True)/, "medium", "torch.load without weights_only=True can run code hidden in a model file"],
    [/yaml\.load\s*\((?![^)]*SafeLoader)/, "medium", "yaml.load without SafeLoader can run code; use yaml.safe_load"],
    [/shell\s*=\s*True/, "medium", "Runs system commands with shell=True, which allows command injection"],
    [/debug\s*=\s*True|DEBUG\s*=\s*True/, "medium", "Debug mode left on: can show internal details or allow code to be run"],
    [/http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|www\.w3\.org|schemas\.|json-schema)/, "low", "Uses plain http:// links, which are not encrypted"],
  ];
  const isData = (p) => /\.(csv|tsv|json|txt|xml|ipynb)$/i.test(p);
  const isCode = (p) => /\.(py|js|ts|jsx|tsx|r|java|cs|go|rb|php|ipynb|sh|ya?ml|toml|cfg|ini|env)$/i.test(p) || /(^|\/)\.env/.test(p);

  function codeScan(files) {
    files = (files || []).filter((f) => f && typeof f.text === "string");
    const paths = files.map((f) => f.path.replace(/\\/g, "/"));
    const lower = paths.map((p) => p.toLowerCase());
    const findings = []; // { level: good|high|medium|low, area, text, where }
    const add = (level, area, text, where) => findings.push({ level, area, text, where: where || "" });
    const anyPath = (re) => lower.some((p) => re.test(p));
    const readme = files.filter((f) => /(^|\/)readme(\.md|\.txt|\.rst)?$/i.test(f.path)).map((f) => f.text).join("\n");

    // 1. Housekeeping evidence
    const hasTests = anyPath(/(^|\/)tests?\//) || anyPath(/(^|\/)test_[^/]+\.py$/) || anyPath(/_test\.py$|\.test\.[jt]sx?$|\.spec\.[jt]sx?$/);
    hasTests ? add("good", "Testing", "Automatic tests found") : add("medium", "Testing", "No automatic tests found - changes could break the tool without anyone noticing");
    anyPath(/(^|\/)licen[cs]e(\.|$)/) ? add("good", "Documentation", "Licence file found") : add("low", "Documentation", "No licence file - others cannot tell how they may reuse it");
    readme ? add("good", "Documentation", "README found") : add("medium", "Documentation", "No README describing what the tool does and its limits");
    const modelCard = anyPath(/model[_-]?card/) || /model card|intended use|limitations/i.test(readme);
    modelCard ? add("good", "Documentation", "Model card or 'intended use / limitations' section found") : add("medium", "Documentation", "No model card (purpose, data, performance and limits of the AI)");
    const versioning = anyPath(/(^|\/)citation\.cff$|(^|\/)\.zenodo\.json$|(^|\/)changelog/);
    versioning ? add("good", "Release records", "Citation, Zenodo or changelog file found (release records)") : add("low", "Release records", "No changelog or citation file to record releases");
    const ci = anyPath(/^\.github\/workflows\//) || anyPath(/(^|\/)\.gitlab-ci\.yml$/);
    const depBot = anyPath(/^\.github\/dependabot\.ya?ml$/) || files.some((f) => /pip-audit|npm audit|safety check|bandit|codeql|snyk|trivy/i.test(f.text) && /workflows|\.ya?ml$/.test(f.path));
    ci ? add("good", "Automation", "Automatic build or test pipeline found") : add("low", "Automation", "No automatic pipeline to run tests on every change");
    depBot ? add("good", "Security updates", "Automatic dependency or security scanning found (e.g. Dependabot, pip-audit, CodeQL)") : add("medium", "Security updates", "No automatic check for unsafe packages - add Dependabot or pip-audit");
    const lock = anyPath(/(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|pipfile\.lock|requirements\.lock|uv\.lock)$/);
    const sbom = anyPath(/sbom|cyclonedx|bom\.(json|xml)$|spdx/);
    sbom ? add("good", "Supply chain", "Software bill of materials (SBOM) found") : add("low", "Supply chain", "No software bill of materials (list of every component and version)");
    const drift = files.some((f) => /\bdrift\b|evidently|alibi_detect|nannyml|population stability/i.test(f.text) && isCode(f.path));
    if (drift) add("good", "Monitoring", "Code that monitors data or performance drift found");
    const logging = files.some((f) => /import logging|logging\.getLogger|winston|pino|audit[_ ]?log/i.test(f.text) && isCode(f.path));
    logging ? add("good", "Monitoring", "Logging found (needed for an audit trail)") : add("low", "Monitoring", "No logging found - hard to investigate problems later");

    // 2. Packages: pinned versions and known flaws
    const pkgs = [];
    files.filter((f) => /(^|\/)requirements[^/]*\.txt$/i.test(f.path)).forEach((f) => f.text.split(/\r?\n/).forEach((ln) => {
      const m = ln.replace(/#.*/, "").trim().match(/^([A-Za-z0-9_.\-\[\]]+)\s*(==|>=|~=|<=|>|<)?\s*([0-9][^\s;,]*)?/);
      if (m && m[1] && !m[1].startsWith("-")) pkgs.push({ eco: "python", name: m[1].replace(/\[.*\]/, "").toLowerCase(), op: m[2] || "", ver: m[3] || "", where: f.path });
    }));
    files.filter((f) => /(^|\/)package\.json$/i.test(f.path)).forEach((f) => { try { const j = JSON.parse(f.text);
      Object.entries(Object.assign({}, j.dependencies, j.devDependencies)).forEach(([n, v]) => pkgs.push({ eco: "npm", name: n.toLowerCase(), op: /^\d/.test(v) ? "==" : "range", ver: String(v).replace(/^[^\d]*/, ""), where: f.path })); } catch (e) { /* not valid JSON */ } });
    const unpinned = pkgs.filter((x) => x.eco === "python" && x.op !== "==");
    if (pkgs.length) add(unpinned.length ? "low" : "good", "Supply chain", unpinned.length ? `${unpinned.length} of ${pkgs.filter((x) => x.eco === "python").length} Python packages have no exact version (==), so a new, untested version could be installed: ${unpinned.slice(0, 6).map((x) => x.name).join(", ")}` : `All ${pkgs.length} packages have versions recorded`);
    const vulnerable = [];
    // An exact version (==) below the fix is a known flaw; a minimum version (>=) below the fix only ALLOWS one to be installed.
    const allowsOld = [];
    pkgs.forEach((x) => (VULN_PKGS[x.eco] || []).forEach(([n, fixed, why]) => {
      if (x.name !== n || !x.ver || !verLt(x.ver, fixed)) return;
      (x.op === "==" ? vulnerable : allowsOld).push(`${x.name} ${x.op === "==" ? x.ver : x.op + x.ver} (fixed in ${fixed}) - ${why}`);
    }));
    vulnerable.forEach((v) => add("high", "Unsafe package", v));
    allowsOld.forEach((v) => add("low", "Unsafe package", `Minimum version still allows a flawed release: ${v}. Raise the minimum`));

    // 3. Secrets, risky code and personal data
    const secrets = [], personal = [];
    files.forEach((f) => {
      const path = f.path;
      if (/(^|\/)\.env(\.|$)/.test(path) && !/example|sample|template/i.test(path)) secrets.push({ what: "Environment file with settings and keys committed to the project", where: path });
      if (isCode(path) || /\.(json|txt|md)$/i.test(path)) SECRET_RULES.forEach(([re, what]) => { const m = f.text.match(re); if (m && !/example|your[_-]?|xxx|changeme|placeholder|<|\$\{/i.test(m[0])) secrets.push({ what, where: path }); });
      if (isCode(path) && !/\.(ya?ml|toml|cfg|ini)$/i.test(path)) {
        // Ignore comments and quoted sentences (strings containing spaces), so explanations like this checker's own messages are not flagged.
        const body = f.text.split(/\r?\n/).filter((ln) => !/^\s*(#|\/\/|\*|\/\*)/.test(ln)).join("\n")
          .replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, (q) => (/[ \t]/.test(q) ? '""' : q));
        RISKY_CODE.forEach(([re, level, why]) => { if (re.test(body)) add(level, "Risky code", why, path); });
      }
      if (isData(path)) {
        const sample = f.text.slice(0, 200000);
        // In project files, count a postcode only in its usual spaced form ("LS17 6AB"): unspaced matches are mostly colour codes or IDs.
        const hits = scanText(sample).findings.filter((x) => x.kind === "Personal data" && (x.why !== "UK postcode" || /\s/.test(x.match)));
        if (hits.length) personal.push({ where: path, kinds: Array.from(new Set(hits.map((x) => x.why))).slice(0, 3) });
      }
    });
    secrets.forEach((x) => add("high", "Secrets", `${x.what} - remove it, change the key and keep secrets outside the code`, x.where));
    personal.forEach((x) => add("high", "Personal data", `Possible personal data in a project file: ${x.kinds.join("; ")}. Use synthetic or pseudonymised data instead`, x.where));
    if (!secrets.length) add("good", "Secrets", "No passwords or keys found in the files checked");
    if (!personal.length && files.some((f) => isData(f.path))) add("good", "Personal data", "No NHS numbers, emails, phone numbers or postcodes found in the data files checked");

    // 4. AI components used (models, products, suppliers), to be checked against the AI Incident Database
    const components = [];
    (K.CODE_AI_SIGNALS || []).forEach(([re, name]) => {
      const f = files.find((x) => isCode(x.path) || /requirements|package\.json|pyproject|\.toml$/i.test(x.path) ? re.test(x.text) : false);
      if (f && !components.some((c) => c.name === name)) components.push({ name, where: f.path });
    });
    components.forEach((c) => add("info", "AI component", `Uses ${c.name} - checked against the AI Incident Database in the risk register`, c.where));

    // 5. Safeguards the evidence suggests (the user confirms them), and risks to add to the register
    const suggest = [];
    if (modelCard) suggest.push("modelCard");
    if (versioning) suggest.push("versioning");
    if (depBot) suggest.push("patching");
    if (sbom || lock) suggest.push("supplier");
    if (drift) suggest.push("monitor");
    if (logging && /audit/i.test(files.map((f) => f.text).join(" ").slice(0, 2000000))) suggest.push("auditLog");
    if (!personal.length && files.some((f) => /synthetic|made-up|simulated|fake/i.test(f.path + " " + f.text.slice(0, 3000)) && isData(f.path))) suggest.push("pseudo");
    const risks = [];
    if (secrets.length) risks.push({ hazard: `Passwords or keys found in the code (${secrets.length})`, sev: 4, likely: 4, action: "Remove secrets from the code, change every exposed key, use a secrets store" });
    if (personal.length) risks.push({ hazard: `Possible personal data stored with the code (${personal.length} file${personal.length > 1 ? "s" : ""})`, sev: 4, likely: 3, action: "Delete real data from the project and its history; use synthetic data" });
    if (vulnerable.length) risks.push({ hazard: `Packages with known security flaws (${vulnerable.length})`, sev: 4, likely: 3, action: "Upgrade the listed packages and add automatic dependency checks" });
    const highCode = findings.filter((x) => x.area === "Risky code" && x.level === "high");
    if (highCode.length) risks.push({ hazard: "Risky code patterns (eval or switched-off HTTPS checks)", sev: 4, likely: 3, action: "Replace eval/exec and turn HTTPS certificate checks back on" });
    if (!hasTests) risks.push({ hazard: "No automatic tests, so changes may break the tool unnoticed", sev: 3, likely: 3, action: "Add automatic tests for the main calculations and safety rules" });

    const count = (lv) => findings.filter((x) => x.level === lv).length;
    const summary = { files: files.length, packages: pkgs.length, good: count("good"), high: count("high"), medium: count("medium"), low: count("low") };
    const colour = summary.high ? "red" : summary.medium ? "amber" : "green";
    const order = { high: 0, medium: 1, low: 2, info: 3, good: 4 };
    findings.sort((a, b) => order[a.level] - order[b.level]);
    return { summary, colour, findings, suggest: Array.from(new Set(suggest)), risks, packages: pkgs, components };
  }

  /* ---------------- Ethics by Design ---------------- */
  function principleStatus(p, list) {
    return list.map((pr) => {
      const rel = pr.controls.filter((id) => applies(p, id));
      const ok = rel.filter((id) => has(p, id));
      const pct = rel.length ? Math.round((100 * ok.length) / rel.length) : 100;
      const b = pct >= 75 ? ["Strong", "green"] : pct >= 40 ? ["Partial", "amber"] : ["Weak", "red"];
      return Object.assign({}, pr, { score: pct, status: b[0], colour: b[1], missing: rel.filter((id) => !has(p, id)).map((id) => CTRL[id].text) });
    });
  }
  /* Fairness check on results split by patient group.
   * groups: [{group, tp, fn, fp, tn}] - counts of true/false positives/negatives for each group.
   * Sensitivity = share of real cases the tool caught; selection rate = share of people it flagged.
   * Equal-opportunity gap = biggest difference in sensitivity; disparate-impact ratio = lowest / highest
   * selection rate (below 0.8 fails the "four-fifths" rule of thumb). */
  function fairness(groups) {
    const g = groups.map((x) => {
      const tp = +x.tp || 0, fn = +x.fn || 0, fp = +x.fp || 0, tn = +x.tn || 0, n = tp + fn + fp + tn;
      return { group: x.group, n, sens: tp + fn ? tp / (tp + fn) : 0, fpr: fp + tn ? fp / (fp + tn) : 0, sel: n ? (tp + fp) / n : 0, missed: fn };
    }).filter((x) => x.n > 0);
    if (g.length < 2) return { groups: g, findings: ["Enter at least two groups to compare."], level: "Not enough data", colour: "amber" };
    const sens = g.map((x) => x.sens), sel = g.map((x) => x.sel);
    const gap = Math.max(...sens) - Math.min(...sens);
    const di = Math.max(...sel) ? Math.min(...sel) / Math.max(...sel) : 1;
    const worst = g.reduce((a, b) => (b.sens < a.sens ? b : a));
    const findings = [];
    if (gap >= 0.1) findings.push(`The tool misses more real cases in ${worst.group}: it catches ${Math.round(worst.sens * 100)}% of them vs ${Math.round(Math.max(...sens) * 100)}% in the best-served group (gap ${Math.round(gap * 100)} points).`);
    if (di < 0.8) findings.push(`Some groups are flagged much less often: lowest/highest flag rate = ${di.toFixed(2)}, below the 0.8 "four-fifths" rule of thumb.`);
    if (!findings.length) findings.push("No large differences between groups on these results (sensitivity gap under 10 points; flag-rate ratio 0.8 or above).");
    const unfair = gap >= 0.1 || di < 0.8;
    return { groups: g, gap, di, worst: worst.group, findings, level: unfair ? "Unfair results" : "No large gaps", colour: unfair ? (gap >= 0.2 ? "red" : "amber") : "green" };
  }
  function ethicsAgent(profile) {
    const p = normalise(profile);
    const principles = principleStatus(p, K.ETHICS_PRINCIPLES);
    const overall = Math.round(principles.reduce((a, x) => a + x.score, 0) / principles.length);
    return Object.assign({ principles, overall }, band(overall));
  }

  /* ---------------- Privacy by Design ---------------- */
  function dpiaScreen(p) {
    const triggers = [];
    if (p.data !== "none") triggers.push("Health data is special-category data under UK and EU GDPR");
    if ((p.models.includes("ml") || p.models.includes("llm")) && p.data !== "none") triggers.push("Innovative technology (AI) is used on personal data");
    if (p.data !== "none" && (p.agentic || !has(p, "humanSignoff"))) triggers.push("Decisions with significant effects could be automated without a human");
    if (p.data !== "none" && p.users !== "clinicians") triggers.push("Patients, who may be vulnerable, use the system directly");
    if (p.data !== "none" && p.deploy === "ehr") triggers.push("Data is combined from the hospital record system");
    const need = triggers.length >= 2 ? "DPIA required" : triggers.length ? "DPIA advised" : "DPIA not needed for personal data (none is processed) - record this decision";
    return { triggers, need, colour: triggers.length >= 2 ? (has(p, "dpia") ? "green" : "red") : triggers.length ? "amber" : "green", done: has(p, "dpia") };
  }
  function privacyAgent(profile) {
    const p = normalise(profile);
    const principles = principleStatus(p, K.PRIVACY_PRINCIPLES);
    const overall = Math.round(principles.reduce((a, x) => a + x.score, 0) / principles.length);
    return Object.assign({ principles, overall, dpia: dpiaScreen(p) }, band(overall));
  }
  /* k-anonymity: every combination of the quasi-identifiers (details that could single someone out when
   * combined, e.g. age, sex and postcode) should be shared by at least k people. */
  function kAnonymity(rows, qi, k) {
    k = k || 5;
    const key = (r) => qi.map((q) => String(r[q])).join(" | ");
    const groups = {};
    rows.forEach((r) => (groups[key(r)] = groups[key(r)] || []).push(r));
    const sizes = Object.values(groups).map((g) => g.length);
    const atRisk = Object.entries(groups).filter(([, g]) => g.length < k);
    const unique = atRisk.filter(([, g]) => g.length === 1).length;
    return { k: sizes.length ? Math.min(...sizes) : 0, target: k, classes: sizes.length, rowsAtRisk: atRisk.reduce((a, [, g]) => a + g.length, 0), unique,
      examples: atRisk.slice(0, 6).map(([kk, g]) => ({ combo: kk, count: g.length })), passes: sizes.length ? Math.min(...sizes) >= k : false };
  }
  /* Generalise (make details less exact). Level 1: age to 10-year bands, postcode district to area letters.
   * Level 2: age to 20-year bands and postcode removed. */
  function generalise(rows, level) {
    level = level || 1;
    const span = level >= 2 ? 20 : 10;
    return rows.map((r) => {
      const o = Object.assign({}, r);
      const age = parseInt(o.age, 10);
      if (!isNaN(age)) { const a = Math.floor(age / span) * span; o.age = `${a}-${a + span - 1}`; }
      if (o.postcode !== undefined) {
        const m = String(o.postcode).trim().toUpperCase().match(/^[A-Z]+/);
        o.postcode = level >= 2 ? "(removed)" : m ? m[0] : o.postcode;
      }
      return o;
    });
  }
  /* Suppress: leave out the people whose combination is still shared by fewer than k. */
  function suppress(rows, qi, k) {
    const key = (r) => qi.map((q) => String(r[q])).join(" | ");
    const n = {};
    rows.forEach((r) => (n[key(r)] = (n[key(r)] || 0) + 1));
    return rows.filter((r) => n[key(r)] >= k);
  }

  /* ---------------- V model ---------------- */
  function vModel(profile) {
    const p = normalise(profile);
    const phases = K.PHASES.map((ph) => {
      const cs = K.CONTROLS.filter((c) => c.phase === ph.id && applies(p, c.id));
      const got = cs.filter((c) => has(p, c.id));
      const pct = cs.length ? Math.round((100 * got.reduce((a, c) => a + c.w, 0)) / cs.reduce((a, c) => a + c.w, 0)) : 100;
      return Object.assign({}, ph, { score: pct, colour: pct >= 75 ? "green" : pct >= 40 ? "amber" : "red", missing: cs.filter((c) => !has(p, c.id)) });
    });
    // grid: dimension x phase -> [present, applicable]
    const grid = {};
    Object.keys(K.DIMENSIONS).forEach((d) => (grid[d] = Object.fromEntries(K.PHASES.map((ph) => [ph.id, [0, 0]]))));
    K.CONTROLS.forEach((c) => { if (!applies(p, c.id)) return; grid[c.dim][c.phase][1]++; if (has(p, c.id)) grid[c.dim][c.phase][0]++; });
    const weakest = phases.slice().sort((a, b) => a.score - b.score)[0];
    return { phases, grid, weakest };
  }

  /* ---------------- 5. Compliance (jurisdictions chosen by the user) ---------------- */
  function complianceAgent(profile, jurisdictions) {
    const p = normalise(profile);
    const out = (jurisdictions && jurisdictions.length ? jurisdictions : ["UK"]).map((j) => {
      const reg = K.REGULATIONS[j];
      const items = reg.items.filter((it) => it.when(p)).map((it) => {
        const ok = it.controls.filter((id) => has(p, id)).length;
        const status = ok === it.controls.length ? "Evidence in place" : ok ? "Partly evidenced" : "Not yet evidenced";
        return Object.assign({}, it, { status, colour: status[0] === "E" ? "green" : status[0] === "P" ? "amber" : "red",
          missing: it.controls.filter((id) => !has(p, id)).map((id) => CTRL[id].text) });
      });
      return { code: j, name: reg.name, items, ready: items.filter((i) => i.colour === "green").length };
    });
    return { jurisdictions: out };
  }

  /* ---------------- Orchestrator ---------------- */
  // opts: { scenario, codeRisks, radRisks, radActions } - optional stress-test scenario, risks from the code check,
  // and risks/actions found by the radiology agents (report check, AI vs radiologist, accuracy monitor).
  function orchestrate(profile, jurisdictions, opts) {
    const p = normalise(profile);
    opts = opts || {};
    const trust = trustAgent(p), sec = aiSecurityAgent(p), cyber = cyberAgent(p);
    const evidence = incidentEvidence(p.components, opts.aiid);
    const extraRisks = (opts.codeRisks || []).concat((opts.radRisks || []).map((r) => Object.assign({ kind: "accuracy", source: r.source || "Accuracy monitor" }, r)));
    const risk = riskAgent(p, sec, cyber, opts.scenario, extraRisks, evidence), comp = complianceAgent(p, jurisdictions);
    const ethics = ethicsAgent(p), privacy = privacyAgent(p), vm = vModel(p);
    // Each missing control earns points from every agent that needs it; the most-needed come first.
    const votes = {};
    const vote = (text, pts, who) => { if (!text) return; (votes[text] = votes[text] || { text, pts: 0, by: new Set() }); votes[text].pts += pts; votes[text].by.add(who); };
    trust.actions.forEach((c) => vote(c.text, c.w, "Trust"));
    sec.threats.forEach((t) => t.missing.forEach((m) => vote(m, t.score / 5, "AI security")));
    cyber.threats.forEach((t) => t.missing.forEach((m) => vote(m, t.score / 5, "Cyber")));
    risk.rows.forEach((r) => r.actions.forEach((m) => vote(m, r.score / 5, "Risk")));
    comp.jurisdictions.forEach((j) => j.items.forEach((i) => i.missing.forEach((m) => vote(m, 1, "Compliance"))));
    ethics.principles.forEach((pr) => pr.missing.forEach((m) => vote(m, 1, "Ethics")));
    privacy.principles.forEach((pr) => pr.missing.forEach((m) => vote(m, 1, "Privacy")));
    (opts.radActions || []).forEach((a) => vote(a.text, a.pts, a.who || "Accuracy monitor"));
    evidence.items.filter((i) => i.count).forEach((i) => vote(`Review the ${i.count} recorded incidents for ${i.name} (mainly ${((i.domains.find((d) => d[0] !== "Not yet classified") || i.domains[0])[0]).toLowerCase()}) and confirm matching safeguards with the supplier`, Math.min(12, 3 + i.count / 15), "Incident evidence"));
    const plan = Object.values(votes).sort((a, b) => b.pts - a.pts).map((v) => ({ text: v.text, points: Math.round(v.pts * 10) / 10, agents: [...v.by] }));
    return { trust, sec, cyber, risk, comp, ethics, privacy, vm, plan, evidence };
  }

  const api = { normalise, trustAgent, aiSecurityAgent, scanText, nhsNumberValid, cyberAgent, analyseLog, riskAgent, ethicsAgent, fairness, privacyAgent, dpiaScreen, kAnonymity, generalise, suppress, vModel, complianceAgent, orchestrate, riskBand, codeScan, incidentEvidence, componentTerms };
  global.TSAgents = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
