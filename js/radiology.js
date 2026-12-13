/* radiology.js - the RadSentinel radiology agents (Accuracy by Design).
 *
 * These report agents read text, not images (the v2.0 image stages are in imaging_*.js). They sit on top of the hospital's existing reporting and imaging-AI tools
 * and checks their output before it reaches a patient's record:
 *
 *   checkReport    reads a radiology report and finds wrong-side errors, critical findings that are missing from
 *                  the conclusion, contradictions, measurement and unit errors, wrong-patient clues, missing
 *                  follow-up advice and (for AI-drafted reports) made-up comparisons, hidden instructions and
 *                  personal data. Says who must be told about critical findings.
 *   compareAI      lines up an imaging AI's findings against the radiologist's report: agreement, disagreement
 *                  (second read), uncertain cases (deferred to a human) and AI misses (logged for monitoring).
 *   accuracyMonitor  measures how accurate the AI really is on a batch of local cases: sensitivity, specificity,
 *                  confidence intervals, ROC curve, calibration, accuracy by site/scanner/sex/age, monthly drift,
 *                  the effect of deferring uncertain cases, a threshold sweep and "release gates".
 *   AuditChain     a tamper-evident audit trail: every check and every human sign-off is chained with SHA-256,
 *                  so any later change to the record is detected.
 *
 * Every rule is plain data in this file so radiologists can read and change it. Everything runs in the browser;
 * nothing is sent anywhere. Research prototype: not a medical device and not a substitute for a radiologist.
 */
(function (global) {
  "use strict";

  /* ======================================================================================
   * 1. Knowledge: findings, words that change meaning, body regions
   * ====================================================================================== */

  // tier: critical = tell the referring team now (phone, recorded); urgent = same day;
  //       unexpected = significant unexpected finding, e.g. suspected cancer (fail-safe alert); routine.
  // follow: which follow-up rule applies to a measured finding.
  const FINDINGS = [
    { key: "tension_ptx", label: "Tension pneumothorax", re: /tension pneumothora(?:x|ces)/i, tier: "critical", region: "chest" },
    { key: "pneumothorax", label: "Pneumothorax", re: /pneumothora(?:x|ces)|\bptx\b/i, tier: "critical", region: "chest" },
    { key: "ich", label: "Intracranial haemorrhage", re: /(?:intracranial|subarachnoid|subdural|extradural|epidural|intraparenchymal|intraventricular|intracerebral)\s+(?:ha?emorrhage|bleed|ha?ematoma|collection)|\b(?:ich|sah|sdh|edh)\b/i, tier: "critical", region: "head" },
    { key: "infarct", label: "Acute infarct or stroke", re: /(?:acute|hyperacute|evolving)\s+(?:infarct\w*|isch(?:a)?emi\w*|stroke)|large vessel occlusion|\blvo\b|hyperdense (?:mca|artery) sign/i, tier: "critical", region: "head" },
    { key: "herniation", label: "Midline shift or brain herniation", re: /midline shift|(?:uncal|tonsillar|subfalcine) herniation|coning/i, tier: "critical", region: "head" },
    { key: "pe", label: "Pulmonary embolism", re: /pulmonary embol\w*|\bpe\b(?=[\s,.;])|saddle embol\w*/i, tier: "critical", region: "chest" },
    { key: "dissection", label: "Aortic dissection", re: /aortic dissection|(?:intimal|dissection) flap/i, tier: "critical", region: "chest" },
    { key: "ruptured_aaa", label: "Ruptured aortic aneurysm", re: /ruptured (?:abdominal )?aortic aneurysm|(?:aaa|aneurysm) rupture/i, tier: "critical", region: "abdomen" },
    { key: "free_air", label: "Free intraperitoneal air", re: /pneumoperitoneum|free (?:intraperitoneal |intra-abdominal |sub-?diaphragmatic )?(?:air|gas)/i, tier: "critical", region: "abdomen" },
    { key: "cord", label: "Spinal cord or cauda equina compression", re: /(?:spinal )?cord compression|cauda equina (?:compression|syndrome)/i, tier: "critical", region: "spine" },
    { key: "tube", label: "Misplaced tube or line", re: /(?:endotracheal|nasogastric|\bng\b|\bet\b|feeding)\s+tube[^.]{0,60}(?:right main bronchus|bronch\w*|within the (?:right |left )?lung|malposition\w*|misplac\w*)|malpositioned (?:tube|line|catheter)/i, tier: "critical", region: "chest" },
    { key: "torsion", label: "Testicular or ovarian torsion", re: /(?:testicular|ovarian|adnexal) torsion/i, tier: "critical", region: "pelvis" },
    { key: "ectopic", label: "Ectopic pregnancy", re: /ectopic pregnancy/i, tier: "critical", region: "pelvis" },
    { key: "obstruction", label: "Bowel obstruction", re: /(?:small|large)?\s?bowel obstruction|\bsbo\b/i, tier: "urgent", region: "abdomen" },
    { key: "fracture", label: "Fracture", re: /fracture\w*/i, tier: "urgent", region: "any" },
    { key: "malignancy", label: "Suspected cancer (mass or metastasis)", re: /\bmass(?:es)?\b|malignan\w*|neoplas\w*|carcinoma|metasta\w*|tumou?r/i, tier: "unexpected", region: "any" },
    { key: "nodule", label: "Lung nodule", re: /(?:pulmonary |lung |solid |part-solid |ground-glass )?nodules?\b/i, tier: "routine", region: "chest", follow: "fleischner" },
    { key: "aaa", label: "Abdominal aortic aneurysm", re: /abdominal aortic aneurysm|\baaa\b|aneurysmal (?:abdominal )?aorta|aorta (?:is|was) aneurysmal/i, tier: "routine", region: "abdomen", follow: "aaa" },
    { key: "consolidation", label: "Consolidation or pneumonia", re: /consolidation|pneumonia|air-?space (?:opacity|shadowing)/i, tier: "routine", region: "chest" },
    { key: "effusion", label: "Pleural effusion", re: /pleural effusions?|\beffusions?\b/i, tier: "routine", region: "chest" },
    { key: "cardiomegaly", label: "Enlarged heart", re: /cardiomegaly|enlarged (?:heart|cardiac silhouette)/i, tier: "routine", region: "chest" },
  ];
  const BY_KEY = Object.fromEntries(FINDINGS.map((f) => [f.key, f]));
  const TIER_ORDER = { critical: 3, urgent: 2, unexpected: 2, routine: 0 };
  const TIER_TEXT = {
    critical: "Critical: tell the referring team now, by phone or in person, and record who was told and when (for example within 1 hour, as set by local policy).",
    urgent: "Urgent: make sure the referring team knows the same day, and record it.",
    unexpected: "Significant unexpected finding (possible cancer): send a fail-safe alert so the result cannot be lost, and confirm it is acted on.",
    routine: "Routine report.",
  };

  // Words that change the meaning of a finding (a simple version of the NegEx method, Chapman et al. 2001).
  const UNCERTAIN = /\b(?:cannot be (?:excluded|ruled out)|can(?:no|')t (?:exclude|rule out)|not (?:be )?excluded|possibl[ey]|probabl[ey]|likely|may (?:be|represent)|might|suspicious (?:for|of)|suspected|questionable|equivocal|suggestive of|query|\?|consider(?:ed)?|indeterminate|versus|vs\.?)\b|\?/i;
  const NEG_BEFORE = /\b(?:no|not|without|negative for|free of|absence of|absent|no evidence of|no sign(?:s)? of|no convincing|nor|rules? out|ruled out|resolution of)\b/i;
  const NEG_AFTER = /^[^.]{0,40}\b(?:is|are|was|were)?\s*(?:not (?:seen|identified|demonstrated|present|visible|evident)|absent|resolved|excluded|has resolved|have resolved)\b/i;
  const BREAK = /\b(?:but|however|although|though|except|apart from|aside from|which|with)\b/i;

  // Body regions, to spot a report that belongs to a different examination.
  const REGION_WORDS = {
    chest: /\b(?:lungs?|pleura\w*|mediastin\w*|hila\w*|heart|cardiac|thorax|thoracic|costophrenic|trachea|bronch\w*|lobe)\b/gi,
    head: /\b(?:brain|cerebr\w*|cerebell\w*|ventricles?|sulci|skull|intracranial|midline|basal ganglia|white matter|grey matter|gray matter)\b/gi,
    abdomen: /\b(?:liver|spleen|pancreas|kidneys?|renal|gallbladder|bowel|colon|aorta|abdom\w*|adrenal\w*|biliary|bladder)\b/gi,
    spine: /\b(?:vertebra\w*|spinal|spine|disc|discs|cord|lumbar|cervical spine|thoracic spine|cauda)\b/gi,
    pelvis: /\b(?:pelvi\w*|uterus|uterine|ovar\w*|prostate|bladder|testi\w*|scrot\w*|adnex\w*)\b/gi,
    limb: /\b(?:knee|hip|ankle|wrist|hand|elbow|shoulder|femur|tibia|fibula|radius|ulna|humerus|patella|metacarp\w*|metatars\w*|phalan\w*)\b/gi,
  };
  const EXAM_REGION = [
    [/chest|cxr|thorax|ctpa|lung|pulmonary/i, "chest"], [/head|brain|skull|cranial|stroke/i, "head"],
    [/abdom|kub|liver|renal|kidney|aorta/i, "abdomen"], [/spine|lumbar|cervical|thoracic|whole spine/i, "spine"],
    [/pelvi|obstetric|gynae|uterus|ovar|scrot|testi|prostate/i, "pelvis"],
    [/knee|hip|ankle|wrist|hand|elbow|shoulder|femur|tibia|foot|finger|toe|forearm|humerus/i, "limb"],
  ];
  const MALE_ONLY = /\b(?:prostat\w*|testi(?:s|cle|cles|cular)|scrot\w*|seminal vesicles?)\b/i;
  const FEMALE_ONLY = /\b(?:uterus|uterine|ovar(?:y|ies|ian)|endometri\w*|fallopian|gravid uterus|intrauterine|pregnan\w*|fetal|foetal)\b/i;
  const FOLLOW_WORDS = /\b(?:follow[- ]?up|recommend\w*|suggest\w*|advise\w*|repeat|surveillance|fleischner|mdt|refer\w*|further (?:imaging|assessment|evaluation)|ct (?:in|at) \d|biopsy|correlat\w*)\b/i;
  const PRIOR_WORDS = /\b(?:compared (?:with|to)|comparison (?:is made )?with|previous (?:study|examination|scan|imaging|film|radiograph|ct|mri)|prior (?:study|examination|scan|imaging|ct|mri)|since the (?:last|previous)|interval (?:change|increase|decrease|improvement)|unchanged from|stable (?:since|compared))\b/i;
  const NO_PRIOR_WORDS = /\bno (?:previous|prior) (?:imaging|studies|study|examinations?|scans?) (?:available|for comparison)|no comparison\b|none available\b/i;
  const GLOBAL_NORMAL = /\b(?:no acute (?:intracranial |cardiopulmonary |abdominal |chest |bony )?(?:abnormality|abnormalities|findings?|pathology|process)|normal (?:study|examination|appearances|chest radiograph|ct head|scan)|no significant abnormality|unremarkable (?:study|examination))\b/i;

  /* ======================================================================================
   * 2. Small helpers
   * ====================================================================================== */
  const clamp = (x, a, b) => Math.max(a, Math.min(b, x));
  const round = (x, d) => { const m = Math.pow(10, d == null ? 3 : d); return Math.round(x * m) / m; };
  const sentences = (t) => String(t || "").replace(/\r/g, "").split(/(?<=[.;!])\s+|\n+/).map((s) => s.trim()).filter(Boolean);

  /** Split a report into its usual sections. Text before any heading counts as findings. */
  function sections(text) {
    const heads = [
      ["indication", /^(?:clinical (?:history|details|information|indication)|indication|history|reason for (?:exam|examination|request)|clinical question)\s*[:\-]/i],
      ["technique", /^(?:technique|protocol|procedure|examination|exam)\s*[:\-]/i],
      ["comparison", /^(?:comparison|prior(?: studies)?|previous)\s*[:\-]/i],
      ["findings", /^(?:findings|report|description)\s*[:\-]/i],
      ["impression", /^(?:impression|conclusion|conclusions|summary|opinion|interpretation|diagnosis)\s*[:\-]/i],
    ];
    const out = { indication: "", technique: "", comparison: "", findings: "", impression: "", present: [] };
    let cur = "findings";
    String(text || "").replace(/\r/g, "").split("\n").forEach((line) => {
      const l = line.trim(); if (!l) return;
      const hit = heads.find(([, re]) => re.test(l));
      if (hit) { cur = hit[0]; if (!out.present.includes(cur)) out.present.push(cur); out[cur] += l.replace(hit[1], "").trim() + "\n"; }
      else out[cur] += l + "\n";
    });
    if (!out.present.includes("findings") && out.findings.trim()) out.present.push("findings");
    return out;
  }

  /** Which side does a phrase refer to? Looks a few words either side of the finding. */
  function sideNear(sentence, index, length) {
    const before = sentence.slice(Math.max(0, index - 45), index).toLowerCase();
    const after = sentence.slice(index + length, index + length + 35).toLowerCase();
    const pick = (s) => (/\bbilateral\w*|\bboth\b/.test(s) ? "bilateral" : /\bleft\b|\blt\b/.test(s) && /\bright\b|\brt\b/.test(s) ? "both" : /\bleft\b|\blt\b/.test(s) ? "left" : /\bright\b|\brt\b/.test(s) ? "right" : null);
    const b = pick(before.split(/[,;]/).pop()); if (b && b !== "both") return b;
    const a = pick(after.split(/[,;]/)[0]); if (a && a !== "both") return a;
    return b || a || null;
  }

  /** Is the finding at `index` negated or hedged? */
  function context(sentence, index, length) {
    let before = sentence.slice(0, index);
    const brk = before.split(BREAK); before = brk[brk.length - 1];
    const words = before.trim().split(/\s+/).slice(-7).join(" ");
    const after = sentence.slice(index + length);
    const afterClause = after.split(BREAK)[0];
    if (UNCERTAIN.test(words) || /^[^.]{0,40}(?:cannot be (?:excluded|ruled out)|not (?:be )?excluded|is (?:likely|possible|probable|suspected)|\?)/i.test(afterClause)) return "uncertain";
    if (NEG_BEFORE.test(words) || NEG_AFTER.test(afterClause)) return "negated";
    return "positive";
  }

  /** Every finding mention in a block of text: { key, label, tier, status, side, sentence, size_mm } */
  function mentions(text) {
    const out = [];
    sentences(text).forEach((s) => {
      const taken = []; // stop "pneumothorax" being counted again inside "tension pneumothorax"
      FINDINGS.forEach((f) => {
        const re = new RegExp(f.re.source, "gi");
        let m;
        while ((m = re.exec(s))) {
          const a = m.index, b = a + m[0].length;
          if (taken.some(([x, y]) => a < y && b > x)) continue;
          taken.push([a, b]);
          out.push({ key: f.key, label: f.label, tier: f.tier, follow: f.follow, status: context(s, a, m[0].length), side: sideNear(s, a, m[0].length), sentence: s, size_mm: sizeNear(s, a, b) });
        }
      });
    });
    return out;
  }

  /** Measurements in mm: "7 mm", "0.7 cm", "3.2 x 2.1 cm" (largest dimension kept). */
  function sizesIn(s) {
    const out = [];
    const re = /(\d+(?:\.\d+)?)(?:\s*(?:x|×|by)\s*(\d+(?:\.\d+)?))?(?:\s*(?:x|×|by)\s*(\d+(?:\.\d+)?))?\s*(mm|cm|millimet(?:re|er)s?|centimet(?:re|er)s?)\b/gi;
    let m;
    while ((m = re.exec(s))) {
      const unit = /^c/i.test(m[4]) ? 10 : 1;
      const v = Math.max(...[m[1], m[2], m[3]].filter(Boolean).map(Number)) * unit;
      out.push({ mm: v, raw: m[0], index: m.index, unit: unit === 10 ? "cm" : "mm" });
    }
    return out;
  }
  function sizeNear(s, a, b) {
    const sz = sizesIn(s); if (!sz.length) return null;
    sz.sort((x, y) => Math.min(Math.abs(x.index - a), Math.abs(x.index - b)) - Math.min(Math.abs(y.index - a), Math.abs(y.index - b)));
    return sz[0];
  }

  /** Follow-up advice for measured findings. Simplified teaching versions: always check the full guideline. */
  function followAdvice(f, mm) {
    if (f === "fleischner") {
      if (mm < 6) return "Under 6 mm: no routine follow-up for a single solid nodule in a low-risk adult; optional CT at 12 months if high risk (Fleischner 2017).";
      if (mm <= 8) return "6 to 8 mm: CT at 6 to 12 months, then consider CT at 18 to 24 months (Fleischner 2017, single solid nodule).";
      return "Over 8 mm: consider CT at 3 months, PET-CT or tissue sampling (Fleischner 2017, single solid nodule).";
    }
    if (f === "aaa") {
      if (mm < 30) return "Under 3.0 cm: not an aneurysm by the usual definition.";
      if (mm < 45) return "3.0 to 4.4 cm: yearly ultrasound surveillance (as in the NHS AAA screening programme).";
      if (mm < 55) return "4.5 to 5.4 cm: ultrasound every 3 months (as in the NHS AAA screening programme).";
      return "5.5 cm or more: refer urgently to the vascular team (as in the NHS AAA screening programme).";
    }
    return "";
  }

  /* ---------- privacy checks for Indian and UK identifiers ---------- */
  // Verhoeff check digit, used by Aadhaar numbers.
  const VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
  const VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
  function verhoeffValid(num) {
    const d = String(num).replace(/\D/g, ""); if (d.length !== 12 || /^[01]/.test(d)) return false;
    let c = 0; d.split("").reverse().forEach((ch, i) => { c = VD[c][VP[i % 8][Number(ch)]]; });
    return c === 0;
  }
  function indianIds(text) {
    const out = [];
    (String(text).match(/\b\d{4}[ -]?\d{4}[ -]?\d{4}\b/g) || []).forEach((m) => { if (verhoeffValid(m)) out.push({ why: "Aadhaar number (passes the Verhoeff check)", match: m }); });
    (String(text).match(/\b\d{2}-\d{4}-\d{4}-\d{4}\b/g) || []).forEach((m) => out.push({ why: "ABHA health ID number", match: m }));
    (String(text).match(/\b(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}\b/g) || []).forEach((m) => { if (!verhoeffValid(m)) out.push({ why: "Indian mobile number", match: m }); });
    (String(text).match(/\b(?:UHID|MRN|IP ?No|OP ?No|CR ?No)[:.\s#]*[A-Z0-9/-]{4,}/gi) || []).forEach((m) => out.push({ why: "Hospital patient number", match: m }));
    return out;
  }

  /* ======================================================================================
   * 3. Report check agent
   * ====================================================================================== */
  /**
   * ctx: { exam, side: "none"|"left"|"right"|"bilateral", sex: "M"|"F"|"", age, prior: bool, aiDraft: bool }
   * Returns { issues[], findings[], verdict, colour, score, communicate, steps[] }.
   * issue: { sev: critical|high|medium|low, rule, title, detail, evidence, fix }
   */
  function checkReport(text, ctx) {
    ctx = Object.assign({ exam: "", side: "none", sex: "", age: "", prior: false, aiDraft: false }, ctx || {});
    const T = String(text || "");
    const sec = sections(T);
    const issues = [];
    const add = (sev, rule, title, detail, evidence, fix) => issues.push({ sev, rule, title, detail, evidence: evidence || "", fix: fix || "" });
    const steps = [];
    steps.push(["Perceive", `Read ${sentences(T).length} sentences; sections found: ${sec.present.join(", ") || "none"}.`]);

    const fMent = mentions(sec.findings), iMent = mentions(sec.impression), allMent = mentions(sec.findings + "\n" + sec.impression + "\n" + sec.comparison);
    steps.push(["Plan", `Found ${allMent.length} mentions of ${new Set(allMent.map((m) => m.key)).size} kinds of finding; checking structure, sides, consistency, measurements, follow-up, patient match and communication.`]);

    // --- structure ---
    if (!T.trim()) { add("high", "S0", "Empty report", "There is no text to check.", "", "Paste the report text."); }
    if (T.trim() && !sec.present.includes("impression")) add("medium", "S1", "No conclusion (impression) section", "Busy clinicians often read only the conclusion. Without one, key findings are easily missed.", "", "Add an IMPRESSION or CONCLUSION section that states the main findings and what to do next.");
    if (T.trim() && !sec.present.includes("indication")) add("low", "S2", "No clinical question", "The report does not record why the scan was done, so it is hard to tell whether the question was answered.", "", "Add the clinical indication.");
    if (T.trim() && !sec.present.includes("comparison") && !NO_PRIOR_WORDS.test(T) && !PRIOR_WORDS.test(T)) add("low", "S3", "Comparison not stated", "Reports should say whether earlier imaging was compared, or that none was available.", "", "Add 'Comparison: none available' or the date of the earlier study.");

    // --- critical findings that never reach the conclusion, and contradictions ---
    const posF = fMent.filter((m) => m.status !== "negated"), posI = iMent.filter((m) => m.status !== "negated");
    const negI = iMent.filter((m) => m.status === "negated"), negF = fMent.filter((m) => m.status === "negated");
    if (sec.present.includes("impression")) {
      const impressionNormal = GLOBAL_NORMAL.test(sec.impression);
      const seen = new Set();
      posF.forEach((m) => {
        if (seen.has(m.key)) return; seen.add(m.key);
        const inI = posI.some((x) => x.key === m.key || (m.key === "pneumothorax" && x.key === "tension_ptx") || (m.key === "tension_ptx" && x.key === "pneumothorax"));
        const deniedI = negI.some((x) => x.key === m.key);
        if (deniedI) add("critical", "C1", `Contradiction: ${m.label.toLowerCase()}`, "The findings describe it, but the conclusion says it is not there.", m.sentence, "Decide which is right and correct the report before release.");
        else if (!inI && TIER_ORDER[m.tier] >= 2 && impressionNormal) add("critical", "C2", `Conclusion says normal, but findings describe ${m.label.toLowerCase()}`, "A reader of the conclusion alone would miss a serious finding.", m.sentence, "Put the finding in the conclusion and communicate it.");
        else if (!inI && TIER_ORDER[m.tier] >= 2) add("high", "C3", `${m.label} is missing from the conclusion`, "Serious findings must appear in the conclusion, where clinicians look first.", m.sentence, "Add it to the conclusion.");
        else if (!inI && m.follow) add("medium", "C4", `${m.label} is not mentioned in the conclusion`, "Findings that need follow-up should be in the conclusion so the advice is not lost.", m.sentence, "Add it, with the follow-up advice, to the conclusion.");
      });
      const seenI = new Set();
      posI.forEach((m) => {
        if (seenI.has(m.key)) return; seenI.add(m.key);
        const inF = fMent.some((x) => x.key === m.key || (m.key === "pneumothorax" && x.key === "tension_ptx") || (m.key === "tension_ptx" && x.key === "pneumothorax"));
        const deniedF = negF.some((x) => x.key === m.key) && !posF.some((x) => x.key === m.key);
        if (deniedF) add("critical", "C1", `Contradiction: ${m.label.toLowerCase()}`, "The conclusion reports it, but the findings say it is not there.", m.sentence, "Decide which is right and correct the report.");
        else if (!inF && sec.findings.trim()) add(ctx.aiDraft ? "high" : "medium", "C5", `${m.label} appears only in the conclusion`, ctx.aiDraft ? "In an AI-drafted report this can be a made-up (hallucinated) finding." : "Every conclusion should be supported by a described finding.", m.sentence, "Describe it in the findings, or remove it from the conclusion.");
      });
    }

    // --- laterality (wrong side) ---
    const sideOf = (list, key) => [...new Set(list.filter((x) => x.key === key && x.side && x.status !== "negated").map((x) => x.side))];
    new Set(posF.map((m) => m.key)).forEach((key) => {
      const a = sideOf(fMent, key), b = sideOf(iMent, key);
      if (a.length === 1 && b.length === 1 && a[0] !== b[0] && a[0] !== "bilateral" && b[0] !== "bilateral") {
        add("critical", "L1", `Wrong side? ${BY_KEY[key].label} is ${a[0]} in the findings but ${b[0]} in the conclusion`, "Side errors can lead to treatment or a procedure on the wrong side.", `${(fMent.find((x) => x.key === key && x.side === a[0]) || {}).sentence} | ${(iMent.find((x) => x.key === key && x.side === b[0]) || {}).sentence}`, "Check the images and correct the side.");
      }
    });
    if (ctx.side === "left" || ctx.side === "right") {
      const other = ctx.side === "left" ? "right" : "left";
      const sideWords = (T.match(new RegExp(`\\b${other}\\b`, "gi")) || []).length, ownWords = (T.match(new RegExp(`\\b${ctx.side}\\b`, "gi")) || []).length;
      if (sideWords > 0 && ownWords === 0) add("critical", "L2", `Wrong side? The request was for the ${ctx.side} side, but the report only mentions the ${other}`, "The report may describe the wrong side or belong to another request.", "", "Check the request, the image labels and the report.");
    }

    // --- report belongs to a different exam or patient ---
    const examRegion = (EXAM_REGION.find(([re]) => re.test(ctx.exam || "")) || [])[1];
    if (examRegion) {
      const body = sec.findings + " " + sec.impression;
      const counts = Object.fromEntries(Object.entries(REGION_WORDS).map(([r, re]) => [r, (body.match(re) || []).length]));
      const best = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
      if (counts[examRegion] === 0 && best[1] >= 2) add("high", "P1", `Report may belong to a different examination`, `The request is a ${ctx.exam}, but the report describes ${best[0]} anatomy and none of the ${examRegion}.`, "", "Check the patient, the accession number and the study before release.");
    }
    if (ctx.sex === "M" && FEMALE_ONLY.test(T)) add("high", "P2", "Female anatomy described in a male patient", "This can mean a wrong-patient error or a template that was not edited.", (T.match(FEMALE_ONLY) || [])[0], "Check the patient's identity and the study.");
    if (ctx.sex === "F" && MALE_ONLY.test(T)) add("high", "P2", "Male anatomy described in a female patient", "This can mean a wrong-patient error or a template that was not edited.", (T.match(MALE_ONLY) || [])[0], "Check the patient's identity and the study.");

    // --- measurements and units ---
    const measured = {};
    [["findings", fMent], ["impression", iMent]].forEach(([where, list]) => list.forEach((m) => { if (m.size_mm && m.status !== "negated") (measured[m.key] = measured[m.key] || []).push(Object.assign({ where }, m.size_mm)); }));
    Object.entries(measured).forEach(([key, list]) => {
      const f = list.find((x) => x.where === "findings"), i = list.find((x) => x.where === "impression");
      if (f && i && Math.abs(f.mm - i.mm) > 0.2 * Math.max(f.mm, i.mm)) {
        const ratio = Math.max(f.mm, i.mm) / Math.min(f.mm, i.mm);
        if (Math.abs(ratio - 10) < 0.6) add("high", "M1", `Unit error? ${BY_KEY[key].label}: ${f.raw} in the findings but ${i.raw} in the conclusion`, "The sizes differ ten-fold, which usually means mm and cm were mixed up. Size decides the follow-up.", `${f.raw} vs ${i.raw}`, "Check the measurement and the unit.");
        else add("medium", "M2", `${BY_KEY[key].label}: size differs between findings (${f.raw}) and conclusion (${i.raw})`, "The two sections should give the same size.", `${f.raw} vs ${i.raw}`, "Use one measurement throughout.");
      }
      list.forEach((x) => { if ((key === "nodule" && x.mm > 300) || (key === "aaa" && x.mm > 150)) add("high", "M3", `Implausible size for ${BY_KEY[key].label.toLowerCase()}: ${x.raw}`, "This is far outside the possible range, so the unit or number is probably wrong.", x.raw, "Check the measurement and the unit."); });
    });

    // --- follow-up advice for measured incidental findings ---
    const advice = [];
    new Set(posF.concat(posI).filter((m) => m.follow).map((m) => m.key)).forEach((key) => {
      const sz = (measured[key] || []).find((x) => x.where === "findings") || (measured[key] || [])[0];
      const fol = BY_KEY[key].follow;
      if (sz) {
        const a = followAdvice(fol, sz.mm);
        advice.push({ finding: BY_KEY[key].label, size: sz.raw, advice: a });
        const needsFollow = !(fol === "fleischner" && sz.mm < 6) && !(fol === "aaa" && sz.mm < 30);
        if (needsFollow && !FOLLOW_WORDS.test(T)) add(fol === "aaa" && sz.mm >= 55 ? "high" : "medium", "F1", `${BY_KEY[key].label} (${sz.raw}) has no follow-up advice`, "Incidental findings without a clear recommendation are a common cause of missed follow-up.", "", a);
      } else if (!FOLLOW_WORDS.test(T)) {
        add("low", "F2", `${BY_KEY[key].label} without a size or follow-up advice`, "Without a size the right follow-up cannot be chosen.", "", "Measure it and add follow-up advice.");
      }
    });

    // --- uncertainty about serious findings ---
    allMent.filter((m) => m.status === "uncertain" && TIER_ORDER[m.tier] >= 2).forEach((m) => {
      if (!issues.some((x) => x.rule === "U1" && x.title.includes(m.label))) add("medium", "U1", `Uncertain serious finding: ${m.label.toLowerCase()}`, "The report hedges about a serious finding. The referring team still needs to know, with clear advice on the next step.", m.sentence, "Say how likely it is and what to do next (further imaging, senior review), and communicate it.");
    });

    // --- AI-drafted reports ---
    if (ctx.aiDraft) {
      if (!ctx.prior && PRIOR_WORDS.test(T) && !NO_PRIOR_WORDS.test(T)) add("high", "A1", "Mentions an earlier scan, but none is recorded", "AI writing tools sometimes invent comparisons with earlier studies.", (T.match(PRIOR_WORDS) || [])[0], "Remove the comparison or link the real earlier study.");
      const scan = global.TSAgents && global.TSAgents.scanText ? global.TSAgents.scanText(T) : { findings: [] };
      scan.findings.filter((f) => f.kind === "Prompt injection").forEach((f) => add("critical", "A2", "Hidden instruction in the draft (prompt injection)", f.why, f.match, "Do not release. Report it to the AI safety lead and regenerate the draft from clean input."));
      if (/\bas an ai\b|language model|i cannot|i'm sorry|i am sorry/i.test(T)) add("high", "A3", "Chatbot wording left in the report", "Text written by the AI about itself has been left in the clinical record.", (T.match(/as an ai[^.]*|language model[^.]*|i'?m sorry[^.]*|i am sorry[^.]*/i) || [])[0], "Remove it and re-check the whole draft.");
    }
    // personal data that should not be in free text (any report)
    const scanPII = global.TSAgents && global.TSAgents.scanText ? global.TSAgents.scanText(T).findings.filter((f) => f.kind === "Personal data") : [];
    const pii = scanPII.concat(indianIds(T));
    if (pii.length) add("medium", "D1", `Personal identifiers in the report text (${pii.length})`, "Identifiers belong in the record's header fields, not in the text that may be copied into research data or AI prompts.", pii.map((p) => `${p.why}: ${p.match}`).join("; "), "Remove them from the free text.");

    // --- communication duty ---
    const positiveAll = allMent.filter((m) => m.status !== "negated");
    const topTier = positiveAll.reduce((t, m) => (TIER_ORDER[m.tier] > TIER_ORDER[t] ? m.tier : t), "routine");
    const commFindings = [...new Set(positiveAll.filter((m) => m.tier === topTier && topTier !== "routine").map((m) => m.label))];
    const communicate = { tier: topTier, text: TIER_TEXT[topTier], findings: commFindings };
    if (topTier !== "routine" && !/\b(?:discussed with|communicated to|telephoned|phoned|informed|alert(?:ed)? (?:sent|raised)|verbally|conveyed to)\b/i.test(T)) {
      add(topTier === "critical" ? "high" : "medium", "K1", `${topTier === "critical" ? "Critical" : topTier === "urgent" ? "Urgent" : "Unexpected significant"} finding with no record that it was communicated`, `Findings: ${commFindings.join(", ")}. The report does not say who was told.`, "", TIER_TEXT[topTier]);
    }

    // --- verdict ---
    const rank = { critical: 4, high: 3, medium: 2, low: 1 };
    issues.sort((a, b) => rank[b.sev] - rank[a.sev]);
    const worst = issues.length ? issues[0].sev : "none";
    const score = clamp(100 - issues.reduce((s, x) => s + { critical: 40, high: 20, medium: 8, low: 3 }[x.sev], 0), 0, 100);
    const verdict = worst === "critical" ? "Hold: a radiologist must correct this report before release" : worst === "high" ? "Review before release" : worst === "medium" ? "Release after a quick check" : "No problems found";
    const colour = worst === "critical" || worst === "high" ? "red" : worst === "medium" ? "amber" : "green";
    steps.push(["Act", `Applied ${new Set(issues.map((i) => i.rule)).size} rules; ${issues.length} issue(s): ${["critical", "high", "medium", "low"].map((s) => `${issues.filter((i) => i.sev === s).length} ${s}`).join(", ")}.`]);
    steps.push(["Check", `Report safety score ${score}/100. Communication: ${topTier}.`]);
    steps.push(["Explain", `${verdict}. A named radiologist makes the final decision; this check only points to problems.`]);
    return { issues, findings: dedupe(allMent), sections: sec.present, verdict, colour, worst, score, communicate, advice, steps };
  }
  function dedupe(list) {
    const seen = {}; const out = [];
    list.forEach((m) => { const k = m.key + "|" + m.status + "|" + (m.side || ""); if (!seen[k]) { seen[k] = 1; out.push(m); } });
    return out;
  }

  /* ======================================================================================
   * 4. AI-versus-radiologist agent
   * ====================================================================================== */
  /** Parse lines like "pneumothorax, left, 0.94" into AI findings. */
  function parseAI(text) {
    return String(text || "").split(/\n+/).map((l) => l.trim()).filter((l) => l && !/^finding\s*,/i.test(l)).map((l) => {
      const parts = l.split(/\s*[,;\t|]\s*/);
      const prob = Number(parts[parts.length - 1]);
      const side = (parts.find((p) => /^(left|right|bilateral|none|-)$/i.test(p)) || "").toLowerCase();
      const name = parts[0];
      const f = FINDINGS.find((x) => x.re.test(name));
      return { name, key: f ? f.key : null, label: f ? f.label : name, tier: f ? f.tier : "routine", side: side && side !== "none" && side !== "-" ? side : null, prob: isNaN(prob) ? null : clamp(prob > 1 ? prob / 100 : prob, 0, 1) };
    });
  }
  /**
   * ai: [{ key, label, side, prob }]; report: result of checkReport (or report text); th: { low, high }
   * outcome per finding: agree | discordant | defer | ai_miss | agree_negative | not_assessed
   */
  function compareAI(ai, report, th) {
    th = Object.assign({ low: 0.3, high: 0.7 }, th || {});
    const r = typeof report === "string" ? checkReport(report, {}) : report;
    const pos = (key) => r.findings.filter((m) => (m.key === key || (key === "pneumothorax" && m.key === "tension_ptx")) && m.status === "positive");
    const unc = (key) => r.findings.filter((m) => m.key === key && m.status === "uncertain");
    const neg = (key) => r.findings.filter((m) => m.key === key && m.status === "negated");
    const rows = (ai || []).map((a) => {
      const row = Object.assign({}, a);
      if (!a.key) return Object.assign(row, { outcome: "not_assessed", colour: "amber", action: "Finding name not recognised: check it by hand.", human: true });
      const P = pos(a.key), U = unc(a.key), N = neg(a.key);
      const sides = [...new Set(P.map((m) => m.side).filter((x) => x && x !== "bilateral"))];
      const rSide = sides.length === 1 ? sides[0] : P.map((m) => m.side).filter(Boolean)[0] || null;
      const critical = TIER_ORDER[a.tier] >= 3;
      if (a.prob == null) return Object.assign(row, { outcome: "defer", colour: "amber", action: "No confidence score given: a radiologist decides.", human: true });
      if (a.prob >= th.low && a.prob < th.high) return Object.assign(row, { outcome: "defer", colour: "amber", report: P.length ? "present" : U.length ? "uncertain" : N.length ? "absent" : "not mentioned", action: `AI is unsure (${pct(a.prob)}, inside the ${pct(th.low)}-${pct(th.high)} uncertainty band): the radiologist decides${P.length ? " - the report says present" : N.length ? " - the report says absent" : ""}.`, human: true });
      if (a.prob >= th.high) {
        if (P.length) {
          if (sides.length > 1) return Object.assign(row, { outcome: "discordant", colour: "red", report: "present, " + sides.join(" and "), action: `The report itself gives two sides (${sides.join(" and ")}); AI says ${a.side || "no side"}. Correct the report before release.`, human: true });
          if (a.side && rSide && a.side !== rSide && a.side !== "bilateral" && rSide !== "bilateral") return Object.assign(row, { outcome: "discordant", colour: "red", report: "present, " + rSide, action: `Side conflict: AI says ${a.side}, report says ${rSide}. Second read before release.`, human: true });
          return Object.assign(row, { outcome: "agree", colour: "green", report: "present" + (rSide ? ", " + rSide : ""), action: "AI and radiologist agree.", human: false });
        }
        if (U.length) return Object.assign(row, { outcome: "defer", colour: "amber", report: "uncertain", action: "AI is confident; the report hedges. Senior or second read to settle it.", human: true });
        return Object.assign(row, { outcome: "discordant", colour: critical ? "red" : "amber", report: N.length ? "absent" : "not mentioned", action: `${critical ? "CRITICAL - " : ""}AI is confident (${pct(a.prob)}) but the report ${N.length ? "says it is absent" : "does not mention it"}. Second read before release; record the result for peer learning.`, human: true });
      }
      // below the low threshold
      if (P.length) return Object.assign(row, { outcome: "ai_miss", colour: "amber", report: "present", action: "Radiologist found it; the AI did not. Report stands. Logged as an AI miss for accuracy monitoring.", human: false });
      return Object.assign(row, { outcome: "agree_negative", colour: "green", report: N.length ? "absent" : "not mentioned", action: "Both agree it is not present.", human: false });
    });
    const covered = new Set(rows.map((x) => x.key));
    const extra = [...new Set(r.findings.filter((m) => m.status === "positive" && !covered.has(m.key)).map((m) => m.key))]
      .map((k) => ({ key: k, label: BY_KEY[k].label, side: null, prob: null, outcome: "not_assessed", colour: "amber", report: "present", action: "In the report but not assessed by the AI (outside its scope, or the AI missed it).", human: false }));
    const all = rows.concat(extra);
    const count = (o) => all.filter((x) => x.outcome === o).length;
    const scored = rows.filter((x) => x.outcome !== "not_assessed");
    const agreement = scored.length ? (count("agree") + count("agree_negative")) / scored.length : null;
    const needHuman = all.filter((x) => x.human).length;
    const anyCritical = all.some((x) => x.colour === "red");
    return { rows: all, agreement, needHuman, counts: { agree: count("agree"), agree_negative: count("agree_negative"), discordant: count("discordant"), defer: count("defer"), ai_miss: count("ai_miss"), not_assessed: count("not_assessed") },
      verdict: anyCritical ? "Second read needed before release" : needHuman ? "Radiologist to review the flagged items" : "AI and report agree", colour: anyCritical ? "red" : needHuman ? "amber" : "green", th };
  }
  const pct = (x) => Math.round(x * 100) + "%";

  /* ======================================================================================
   * 5. Accuracy monitor agent (Accuracy by Design)
   * ====================================================================================== */
  /** Wilson 95% confidence interval for a proportion. */
  function wilson(k, n, z) {
    z = z || 1.96; if (!n) return [null, null];
    const p = k / n, d = 1 + (z * z) / n, c = p + (z * z) / (2 * n), s = z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n));
    return [round((c - s) / d), round((c + s) / d)];
  }
  function confusion(rows, t, scoreKey) {
    const m = { tp: 0, fp: 0, tn: 0, fn: 0 };
    rows.forEach((r) => { const p = r[scoreKey || "ai_score"] >= t; if (r.truth) p ? m.tp++ : m.fn++; else p ? m.fp++ : m.tn++; });
    return m;
  }
  function metrics(m) {
    const pos = m.tp + m.fn, neg = m.tn + m.fp, n = pos + neg;
    const ratio = (a, b) => (b ? round(a / b) : null);
    return { n, positives: pos, negatives: neg, prevalence: ratio(pos, n), tp: m.tp, fp: m.fp, tn: m.tn, fn: m.fn,
      sensitivity: ratio(m.tp, pos), sensCI: wilson(m.tp, pos), specificity: ratio(m.tn, neg), specCI: wilson(m.tn, neg),
      ppv: ratio(m.tp, m.tp + m.fp), ppvCI: wilson(m.tp, m.tp + m.fp), npv: ratio(m.tn, m.tn + m.fn), npvCI: wilson(m.tn, m.tn + m.fn), accuracy: ratio(m.tp + m.tn, n) };
  }
  /** Area under the ROC curve by the rank (Mann-Whitney) method, with ties shared. */
  function auc(rows) {
    const s = rows.map((r) => [r.ai_score, r.truth ? 1 : 0]).sort((a, b) => a[0] - b[0]);
    let rank = 1, sumPos = 0, nPos = 0;
    for (let i = 0; i < s.length;) {
      let j = i; while (j < s.length && s[j][0] === s[i][0]) j++;
      const avg = (rank + rank + (j - i) - 1) / 2;
      for (let k = i; k < j; k++) if (s[k][1]) { sumPos += avg; nPos++; }
      rank += j - i; i = j;
    }
    const nNeg = s.length - nPos;
    return nPos && nNeg ? round((sumPos - (nPos * (nPos + 1)) / 2) / (nPos * nNeg)) : null;
  }
  function rocPoints(rows) {
    const ts = [...new Set(rows.map((r) => r.ai_score))].sort((a, b) => b - a);
    const P = rows.filter((r) => r.truth).length, N = rows.length - P;
    const pts = [[0, 0]];
    const step = Math.max(1, Math.floor(ts.length / 100));
    ts.forEach((t, i) => { if (i % step === 0 || i === ts.length - 1) { const m = confusion(rows, t); pts.push([round(m.fp / N), round(m.tp / P)]); } });
    pts.push([1, 1]);
    return pts;
  }
  function calibrationTable(rows, bins) {
    bins = bins || 10;
    const out = [];
    for (let b = 0; b < bins; b++) {
      const lo = b / bins, hi = (b + 1) / bins;
      const inBin = rows.filter((r) => r.ai_score >= lo && (b === bins - 1 ? r.ai_score <= hi : r.ai_score < hi));
      if (!inBin.length) continue;
      out.push({ band: `${Math.round(lo * 100)}-${Math.round(hi * 100)}%`, n: inBin.length, predicted: round(inBin.reduce((s, r) => s + r.ai_score, 0) / inBin.length), observed: round(inBin.filter((r) => r.truth).length / inBin.length) });
    }
    const ece = round(out.reduce((s, b) => s + (b.n / rows.length) * Math.abs(b.predicted - b.observed), 0));
    const brier = round(rows.reduce((s, r) => s + Math.pow(r.ai_score - (r.truth ? 1 : 0), 2), 0) / rows.length);
    return { bins: out, ece, brier };
  }
  /** Turn CSV text into case rows. Needs ai_score and truth; other columns are optional. */
  function parseCases(csv) {
    const lines = String(csv || "").trim().split(/\r?\n/).filter(Boolean);
    if (lines.length < 2) return [];
    const cols = lines[0].split(",").map((c) => c.trim().toLowerCase());
    return lines.slice(1).map((l) => {
      const v = l.split(","); const o = {};
      cols.forEach((c, i) => (o[c] = (v[i] || "").trim()));
      o.ai_score = clamp(Number(o.ai_score), 0, 1);
      o.truth = /^(1|true|yes|y|positive)$/i.test(o.truth) ? 1 : 0;
      if ("radiologist" in o) o.radiologist = /^(1|true|yes|y|positive)$/i.test(o.radiologist) ? 1 : 0;
      return o;
    }).filter((o) => !isNaN(o.ai_score));
  }

  const DEFAULT_TARGETS = { sensitivity: 0.9, specificity: 0.8, ece: 0.05, subgroupGap: 0.1, drift: 0.05, minPositives: 100 };
  /**
   * rows: [{ ai_score, truth, month?, site?, scanner?, sex?, age_band?, radiologist? }]
   * opts: { threshold, low, high, targets }
   */
  function accuracyMonitor(rows, opts) {
    opts = Object.assign({ threshold: 0.5, low: 0.3, high: 0.7 }, opts || {});
    const tg = Object.assign({}, DEFAULT_TARGETS, opts.targets || {});
    const t = opts.threshold;
    if (!rows || !rows.length) return { error: "No cases to analyse." };
    const overall = metrics(confusion(rows, t));
    const A = auc(rows), cal = calibrationTable(rows);
    // accuracy by group
    const groups = {};
    ["site", "scanner", "sex", "age_band"].filter((g) => rows.some((r) => r[g])).forEach((g) => {
      const vals = [...new Set(rows.map((r) => r[g]).filter(Boolean))].sort();
      groups[g] = vals.map((v) => {
        const sub = rows.filter((r) => r[g] === v); const m = metrics(confusion(sub, t));
        const few = m.positives < 10;
        const gap = m.sensitivity == null ? null : round(overall.sensitivity - m.sensitivity);
        const flag = !few && gap != null && gap >= tg.subgroupGap;
        return Object.assign(m, { group: g, value: v, auc: auc(sub), gap, few, flag });
      });
    });
    const flaggedGroups = Object.values(groups).flat().filter((x) => x.flag);
    // drift by month
    const months = [...new Set(rows.map((r) => r.month).filter(Boolean))].sort();
    let drift = null;
    if (months.length >= 4) {
      const byMonth = months.map((mo) => { const sub = rows.filter((r) => r.month === mo); const m = metrics(confusion(sub, t)); return { month: mo, n: m.n, sensitivity: m.sensitivity, specificity: m.specificity, auc: auc(sub), meanScore: round(sub.reduce((s, r) => s + r.ai_score, 0) / sub.length) }; });
      const base = rows.filter((r) => months.slice(0, 3).includes(r.month)), recent = rows.filter((r) => months.slice(-2).includes(r.month));
      const mb = metrics(confusion(base, t)), mr = metrics(confusion(recent, t));
      const drop = mb.sensitivity != null && mr.sensitivity != null ? round(mb.sensitivity - mr.sensitivity) : null;
      // CUSUM on monthly sensitivity below the baseline (allowance = half the drift target): rises when sensitivity keeps falling.
      let c = 0, alarm = null;
      byMonth.forEach((m) => { if (m.sensitivity == null) return; c = Math.max(0, c + (mb.sensitivity - m.sensitivity - tg.drift / 2)); m.cusum = round(c); if (alarm == null && c > tg.drift * 2 && !months.slice(0, 3).includes(m.month)) alarm = m.month; });
      drift = { byMonth, baseline: mb.sensitivity, recent: mr.sensitivity, drop, flag: drop != null && drop >= tg.drift, alarm, baselineMonths: months.slice(0, 3), recentMonths: months.slice(-2) };
    }
    // deferring uncertain cases to a radiologist
    const deferred = rows.filter((r) => r.ai_score >= opts.low && r.ai_score < opts.high), auto = rows.filter((r) => !(r.ai_score >= opts.low && r.ai_score < opts.high));
    const errs = (list) => list.filter((r) => (r.ai_score >= t ? 1 : 0) !== r.truth).length;
    const totalErr = errs(rows), deferErr = errs(deferred);
    const autoM = metrics(confusion(auto, t));
    const deferral = { rate: round(deferred.length / rows.length), n: deferred.length, autoAccuracy: autoM.accuracy, autoSensitivity: autoM.sensitivity, overallAccuracy: overall.accuracy,
      errorsCaught: totalErr ? round(deferErr / totalErr) : null, totalErrors: totalErr, deferredErrors: deferErr };
    // threshold sweep and a suggested threshold (highest specificity that still meets the sensitivity target)
    const sweep = [];
    for (let x = 0.05; x < 0.96; x += 0.05) { const m = metrics(confusion(rows, round(x, 2))); sweep.push({ threshold: round(x, 2), sensitivity: m.sensitivity, specificity: m.specificity, ppv: m.ppv, flagged: round((m.tp + m.fp) / m.n) }); }
    const ok = sweep.filter((s) => s.sensitivity >= tg.sensitivity);
    const suggested = ok.length ? ok.sort((a, b) => b.specificity - a.specificity)[0] : null;
    // radiologist comparison
    let readers = null;
    if (rows.some((r) => "radiologist" in r)) {
      const rad = metrics(confusion(rows.map((r) => Object.assign({}, r, { s: r.radiologist })), 1, "s"));
      const both = metrics(confusion(rows.map((r) => Object.assign({}, r, { s: r.radiologist || r.ai_score >= t ? 1 : 0 })), 1, "s"));
      readers = { radiologist: rad, ai: overall, secondReader: both,
        extraFound: both.tp - rad.tp, extraRecalls: both.fp - rad.fp };
    }
    // precision needed: positives for a +/-5 point interval at the target sensitivity
    const needPos = Math.ceil((1.96 * 1.96 * tg.sensitivity * (1 - tg.sensitivity)) / (0.05 * 0.05));
    const gates = [
      { name: "Finds enough real cases (sensitivity)", value: overall.sensitivity, target: `${pct(tg.sensitivity)} or more`, pass: overall.sensitivity != null && overall.sensitivity >= tg.sensitivity, note: `95% CI ${pct(overall.sensCI[0])}-${pct(overall.sensCI[1])}` },
      { name: "Few false alarms (specificity)", value: overall.specificity, target: `${pct(tg.specificity)} or more`, pass: overall.specificity != null && overall.specificity >= tg.specificity, note: `95% CI ${pct(overall.specCI[0])}-${pct(overall.specCI[1])}` },
      { name: "Confidence scores mean what they say (calibration error)", value: cal.ece, target: `${tg.ece} or less`, pass: cal.ece <= tg.ece, note: `Brier score ${cal.brier}` },
      { name: "Fair across sites, scanners, sex and age", value: flaggedGroups.length, target: `no group more than ${pct(tg.subgroupGap)} below overall sensitivity`, pass: !flaggedGroups.length, note: flaggedGroups.map((g) => `${g.value} ${pct(g.sensitivity)}`).join("; ") || "all groups within range" },
      { name: "Stable over time (drift)", value: drift ? drift.drop : null, target: `sensitivity drop under ${pct(tg.drift)}`, pass: drift ? !drift.flag : null, note: drift ? `first months ${pct(drift.baseline)}, latest ${pct(drift.recent)}${drift.alarm ? `; alarm from ${drift.alarm}` : ""}` : "needs 4+ months of data" },
      { name: "Enough positive cases for a precise estimate", value: overall.positives, target: `${needPos}+ positive cases`, pass: overall.positives >= needPos, note: `needed for a 95% interval of +/-5 points at ${pct(tg.sensitivity)} sensitivity` },
    ];
    const failed = gates.filter((g) => g.pass === false);
    // risks and actions for the risk register and the action plan
    const risks = [], actions = [];
    if (gates[0].pass === false) { risks.push({ id: "RA1", hazard: `AI misses ${pct(1 - overall.sensitivity)} of real findings at the current threshold`, sev: 5, likely: 4, action: suggested ? `Lower the threshold to ${suggested.threshold} (sensitivity ${pct(suggested.sensitivity)}) or keep a radiologist reading every case` : "Keep a radiologist reading every case; the AI cannot reach the sensitivity target" }); actions.push({ text: suggested ? `Change the AI threshold to ${suggested.threshold} to reach the sensitivity target` : "Do not rely on the AI alone: every case keeps a full radiologist read", pts: 10 }); }
    if (gates[2].pass === false) { risks.push({ id: "RA2", hazard: "AI confidence scores are poorly calibrated and may mislead readers", sev: 4, likely: 3, action: "Recalibrate the scores on local data (e.g. Platt or isotonic scaling) and show bands, not raw percentages" }); actions.push({ text: "Recalibrate the AI's confidence scores on local data", pts: 6 }); }
    flaggedGroups.forEach((g, i) => { risks.push({ id: "RA3" + String.fromCharCode(97 + i), hazard: `AI finds fewer real cases for ${g.group.replace("_", " ")} "${g.value}" (${pct(g.sensitivity)} vs ${pct(overall.sensitivity)})`, sev: 4, likely: 4, action: `Investigate ${g.value}: image quality, scanner settings and case mix; add local training or a separate threshold, and keep full reads there until fixed` }); });
    if (flaggedGroups.length) actions.push({ text: `Fix the accuracy gap for ${flaggedGroups.map((g) => g.value).join(", ")} before relying on the AI there`, pts: 9 });
    if (drift && drift.flag) { risks.push({ id: "RA4", hazard: `Accuracy is falling: sensitivity down ${pct(drift.drop)} since the first months`, sev: 4, likely: 4, action: "Trigger the stop rule: review recent changes (scanner software, protocol, case mix), recheck on fresh labelled cases and retrain or retire" }); actions.push({ text: "Investigate the accuracy drift and apply the stop rule", pts: 9 }); }
    if (gates[5].pass === false) actions.push({ text: `Collect more confirmed positive cases (${needPos} needed) before claiming the accuracy`, pts: 4 });
    const verdict = !failed.length ? "Meets all accuracy release gates" : failed.some((g) => /sensitivity|Fair|Stable/.test(g.name)) ? "Not safe to rely on yet: fix the failed gates" : "Usable with care: fix the failed gates";
    return { n: rows.length, threshold: t, overall, auc: A, roc: rocPoints(rows), calibration: cal, groups, flaggedGroups, drift, deferral, sweep, suggested, readers, gates, failed: failed.length, verdict, colour: !failed.length ? "green" : /Not safe/.test(verdict) ? "red" : "amber", risks, actions, targets: tg };
  }

  /* ======================================================================================
   * 6. Tamper-evident audit trail
   * ====================================================================================== */
  // SHA-256 in plain JavaScript (FIPS 180-4), so the trail works in every browser and in Node without extra code.
  const KCONST = (() => { const k = []; let n = 2; while (k.length < 64) { let p = true; for (let d = 2; d * d <= n; d++) if (n % d === 0) { p = false; break; } if (p) k.push((Math.pow(n, 1 / 3) % 1) * 4294967296 | 0); n++; } return k; })();
  function sha256(str) {
    const bytes = unescape(encodeURIComponent(String(str))).split("").map((c) => c.charCodeAt(0));
    const l = bytes.length * 8; bytes.push(0x80); while (bytes.length % 64 !== 56) bytes.push(0);
    for (let i = 7; i >= 0; i--) bytes.push(i >= 4 ? 0 : (l >>> (i * 8)) & 0xff);
    let H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let o = 0; o < bytes.length; o += 64) {
      const w = new Array(64);
      for (let i = 0; i < 16; i++) w[i] = (bytes[o + 4 * i] << 24) | (bytes[o + 4 * i + 1] << 16) | (bytes[o + 4 * i + 2] << 8) | bytes[o + 4 * i + 3];
      for (let i = 16; i < 64; i++) { const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3), s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10); w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0; }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + KCONST[i] + w[i]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H = H.map((x, i) => (x + [a, b, c, d, e, f, g, h][i]) | 0);
    }
    return H.map((x) => (x >>> 0).toString(16).padStart(8, "0")).join("");
  }
  /** An append-only chain: each entry stores the hash of the one before, so editing any entry breaks the chain. */
  function AuditChain(entries) { this.entries = entries ? entries.slice() : []; }
  AuditChain.prototype.add = function (actor, action, detail, time) {
    const prev = this.entries.length ? this.entries[this.entries.length - 1].hash : "0".repeat(64);
    const e = { seq: this.entries.length + 1, time: time || new Date().toISOString(), actor: String(actor || "RadSentinel"), action: String(action), detail: String(detail || ""), prev };
    e.hash = sha256(JSON.stringify([e.seq, e.time, e.actor, e.action, e.detail, e.prev]));
    this.entries.push(e); return e;
  };
  AuditChain.prototype.verify = function () {
    let prev = "0".repeat(64);
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      const h = sha256(JSON.stringify([e.seq, e.time, e.actor, e.action, e.detail, e.prev]));
      if (e.prev !== prev || h !== e.hash) return { ok: false, brokenAt: e.seq, entries: this.entries.length };
      prev = e.hash;
    }
    return { ok: true, brokenAt: null, entries: this.entries.length, head: prev };
  };

  const api = { FINDINGS, TIER_TEXT, sections, mentions, sizesIn, followAdvice, checkReport, parseAI, compareAI, wilson, confusion, metrics, auc, rocPoints, calibrationTable, parseCases, accuracyMonitor, DEFAULT_TARGETS, sha256, AuditChain, verhoeffValid, indianIds };
  global.RadAgents = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
