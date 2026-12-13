/* knowledge.js - the knowledge base the RadSentinel agents reason over.
 * (Built on Trust-Sentinel: every Trust-Sentinel stage is kept, with an eighth dimension, Accuracy by Design,
 * radiology hazards and Indian regulations added for radiology AI.)
 *
 * Everything here is plain data so that clinicians, security staff and auditors can read and
 * change it without touching the agents' code. It is a teaching summary written for this
 * research prototype: it paraphrases public frameworks and is NOT a substitute for the
 * official texts (the links are given so readers can check the source).
 *
 *   CONTROLS     safeguards an AI system may have, grouped by V-EGRCSPbyD dimension
 *   AI_THREATS   threats to AI itself (OWASP Top 10 for LLM Applications 2025 + classic ML attacks)
 *   CYBER_THREATS attacks on the hospital or the app around the AI (NCSC / Cyber Essentials view)
 *   HAZARDS      clinical-safety hazards for the risk register (DCB0129-style)
 *   REGULATIONS  obligations by jurisdiction (UK, EU, US, International)
 *   PROFILES     example AI systems to assess (the author's open-source clinical agent apps + one made-up LLM chatbot)
 */
(function (global) {
  "use strict";

  // V-EGRCSPbyD: Validation, Ethics, Governance, Risk, Compliance, Security, Privacy - by design,
  // plus A = Accuracy by Design, added for radiology AI (accuracy measured, monitored and checked on every report).
  const DIMENSIONS = {
    V: "Validation", E: "Ethics", G: "Governance", R: "Risk", C: "Compliance", S: "Security", P: "Privacy", A: "Accuracy",
  };

  // id, text, dimension, weight (1 = good practice, 2 = important, 3 = essential), group shown in the form
  const CONTROLS = [
    // Validation
    { id: "valInternal", text: "Tested on held-out data, with results published", dim: "V", w: 2, group: "Evidence", phase: "VER" },
    { id: "valExternal", text: "Tested on data from another hospital or population (external validation)", dim: "V", w: 3, group: "Evidence", phase: "VAL" },
    { id: "valClinical", text: "Evaluated by clinicians in a pilot or silent-mode study", dim: "V", w: 3, group: "Evidence", phase: "VAL" },
    { id: "monitor", text: "Performance and data drift monitored after go-live", dim: "V", w: 2, group: "Evidence", phase: "OPS" },
    // Ethics
    { id: "bias", text: "Checked for unfair performance across age, sex and ethnic groups", dim: "E", w: 3, group: "People", phase: "VER" },
    { id: "explain", text: "Explains each result in plain language (reasons, not just a score)", dim: "E", w: 2, group: "People", phase: "DES" },
    { id: "humanSignoff", text: "A named clinician makes and signs the final decision", dim: "E", w: 3, group: "People", phase: "DES" },
    { id: "patientVoice", text: "Patients or the public involved in design and testing", dim: "E", w: 1, group: "People", phase: "REQ" },
    { id: "eqia", text: "Equality impact assessment (who could be left out or harmed)", dim: "E", w: 2, group: "People", phase: "REQ" },
    { id: "access", text: "Accessible: plain language, larger text, screen readers, other languages", dim: "E", w: 1, group: "People", phase: "DES" },
    { id: "optOut", text: "Patients can opt out or ask for care without the AI", dim: "E", w: 2, group: "People", phase: "DES" },
    { id: "coi", text: "Conflicts of interest and funding declared", dim: "E", w: 1, group: "People", phase: "REQ" },
    { id: "green", text: "Environmental cost (energy, hardware) considered", dim: "E", w: 1, group: "People", phase: "DES" },
    // Governance
    { id: "owner", text: "Named clinical safety officer and accountable owner", dim: "G", w: 3, group: "Organisation", phase: "REQ" },
    { id: "modelCard", text: "Model card or documentation of purpose, data and limits", dim: "G", w: 2, group: "Organisation", phase: "BLD" },
    { id: "versioning", text: "Version control with release records (e.g. Git + DOI)", dim: "G", w: 1, group: "Organisation", phase: "BLD" },
    { id: "training", text: "Users trained, including on the tool's limits", dim: "G", w: 2, group: "Organisation", phase: "OPS" },
    { id: "feedback", text: "Route for users to report problems and give feedback", dim: "G", w: 1, group: "Organisation", phase: "OPS" },
    // Risk
    { id: "safetyCase", text: "Clinical safety case and hazard log (e.g. DCB0129 / DCB0160)", dim: "R", w: 3, group: "Safety", phase: "REQ" },
    { id: "hardRules", text: "Hard safety rules that always override the AI", dim: "R", w: 3, group: "Safety", phase: "DES" },
    { id: "uncertainty", text: "Flags uncertainty or out-of-range input instead of guessing", dim: "R", w: 2, group: "Safety", phase: "DES" },
    { id: "fallback", text: "Safe fallback when the tool is down (manual process)", dim: "R", w: 2, group: "Safety", phase: "OPS" },
    // Compliance
    { id: "dpia", text: "Data protection impact assessment (DPIA) completed", dim: "C", w: 3, group: "Legal", phase: "REQ" },
    { id: "regClass", text: "Medical-device status decided and documented", dim: "C", w: 3, group: "Legal", phase: "REQ" },
    { id: "consent", text: "Clear notice to users; consent where needed", dim: "C", w: 2, group: "Legal", phase: "DES" },
    { id: "supplier", text: "Supplier and component assurance (software bill of materials)", dim: "C", w: 1, group: "Legal", phase: "BLD" },
    // Security
    { id: "auth", text: "User log-in with multi-factor authentication", dim: "S", w: 3, group: "Security", phase: "BLD" },
    { id: "roles", text: "Role-based access (people see only what they need)", dim: "S", w: 2, group: "Security", phase: "DES" },
    { id: "https", text: "Encryption in transit (HTTPS)", dim: "S", w: 3, group: "Security", phase: "BLD" },
    { id: "patching", text: "Security updates applied within 14 days", dim: "S", w: 3, group: "Security", phase: "OPS" },
    { id: "inputCheck", text: "Input checking and output filtering", dim: "S", w: 2, group: "Security", phase: "BLD" },
    { id: "rateLimit", text: "Rate limiting and abuse protection", dim: "S", w: 1, group: "Security", phase: "BLD" },
    { id: "pentest", text: "Independent penetration test", dim: "S", w: 2, group: "Security", phase: "VER" },
    { id: "auditLog", text: "Tamper-evident audit log of use and decisions", dim: "S", w: 2, group: "Security", phase: "BLD" },
    { id: "incidentPlan", text: "Incident response plan, rehearsed", dim: "S", w: 2, group: "Security", phase: "OPS" },
    { id: "backups", text: "Tested backups kept offline", dim: "S", w: 2, group: "Security", phase: "OPS" },
    { id: "lifecycle", text: "Planned update and retirement dates for software, models and devices", dim: "R", w: 2, group: "Safety", phase: "OPS" },
    // Privacy
    { id: "minimise", text: "Collects the minimum data needed (or none)", dim: "P", w: 3, group: "Privacy", phase: "REQ" },
    { id: "encryptRest", text: "Encryption of stored data", dim: "P", w: 2, group: "Privacy", phase: "BLD" },
    { id: "retention", text: "Retention limits and deletion", dim: "P", w: 2, group: "Privacy", phase: "DES" },
    { id: "pseudo", text: "Pseudonymised or synthetic data for development and testing", dim: "P", w: 2, group: "Privacy", phase: "BLD" },
    { id: "privacyNotice", text: "Plain-language privacy notice (what data, why, how long, who sees it)", dim: "P", w: 2, group: "Privacy", phase: "DES" },
    { id: "rights", text: "Process for people's data rights (access, correction, erasure, objection)", dim: "P", w: 2, group: "Privacy", phase: "OPS" },
    { id: "sharing", text: "Data sharing agreements with every organisation that receives data", dim: "P", w: 2, group: "Privacy", phase: "REQ" },
    { id: "transfers", text: "Safeguards for any data sent abroad (e.g. adequacy or contract clauses)", dim: "P", w: 2, group: "Privacy", phase: "DES" },
    { id: "deidTest", text: "Re-identification risk tested (e.g. k-anonymity) before data is shared", dim: "P", w: 2, group: "Privacy", phase: "VER" },
    // Accuracy by Design (radiology)
    { id: "refStd", text: "Reference standard defined for 'truth' (e.g. two radiologists agreeing, CT or histology)", dim: "A", w: 3, group: "Accuracy (radiology)", phase: "REQ" },
    { id: "thresholdSet", text: "Operating threshold chosen with radiologists (sensitivity first for critical findings)", dim: "A", w: 2, group: "Accuracy (radiology)", phase: "DES" },
    { id: "deferBand", text: "Uncertain AI results deferred to a radiologist (uncertainty band)", dim: "A", w: 3, group: "Accuracy (radiology)", phase: "DES" },
    { id: "criticalComm", text: "Critical results communicated with acknowledgement and time limits", dim: "A", w: 3, group: "Accuracy (radiology)", phase: "DES" },
    { id: "reportCheck", text: "Automatic report checks (wrong side, critical findings, consistency, units)", dim: "A", w: 2, group: "Accuracy (radiology)", phase: "BLD" },
    { id: "sampleSize", text: "Test set large enough, with 95% confidence intervals reported", dim: "A", w: 2, group: "Accuracy (radiology)", phase: "VER" },
    { id: "calibration", text: "AI confidence scores checked for calibration", dim: "A", w: 2, group: "Accuracy (radiology)", phase: "VER" },
    { id: "subgroupAcc", text: "Accuracy reported by site, scanner, sex and age group", dim: "A", w: 3, group: "Accuracy (radiology)", phase: "VER" },
    { id: "localValidation", text: "Validated on local patients, scanners and sites before use (e.g. Indian public-hospital data)", dim: "A", w: 3, group: "Accuracy (radiology)", phase: "VAL" },
    { id: "reportStd", text: "Study reported to CLAIM, STARD-AI or TRIPOD+AI standards", dim: "A", w: 1, group: "Accuracy (radiology)", phase: "VAL" },
    { id: "driftMonitor", text: "Monthly accuracy and drift monitoring, with a stop rule", dim: "A", w: 3, group: "Accuracy (radiology)", phase: "OPS" },
    { id: "discrepancyReview", text: "AI-radiologist disagreements reviewed and learned from (peer learning)", dim: "A", w: 2, group: "Accuracy (radiology)", phase: "OPS" },
    // Image AI safeguards (RadSentinel v2.0: image upload, pattern recognition and draft report)
    { id: "imgQualityGate", text: "Automatic image checks before analysis (size, colour, exposure, clipping, borders, burned-in labels, duplicates, orientation)", dim: "A", w: 3, group: "Image AI", phase: "BLD" },
    { id: "dicomCheck", text: "View, body part, modality and age read from the DICOM header, not just ticked by the user", dim: "A", w: 2, group: "Image AI", phase: "BLD" },
    { id: "abstention", text: "Safe abstention: no draft when the image is unfamiliar, of poor quality or shows an unexplained pattern", dim: "A", w: 3, group: "Image AI", phase: "DES" },
    { id: "patternRules", text: "Pattern rules written as plain data and reviewed by a radiologist", dim: "A", w: 2, group: "Image AI", phase: "DES" },
    { id: "heatmapLabel", text: "Heat maps labelled as attention cues, with side and zone shown as uncertain when the heat is spread", dim: "E", w: 2, group: "Image AI", phase: "DES" },
    { id: "evidenceDraft", text: "Evidence-linked draft from fixed sentences; never says 'no' from a low score", dim: "A", w: 3, group: "Image AI", phase: "BLD" },
    { id: "criticalConfirm", text: "Each critical finding positively confirmed (present or absent) before sign-off", dim: "A", w: 3, group: "Image AI", phase: "DES" },
    { id: "automationBias", text: "Automation-bias monitoring: unchanged-acceptance, edit and abstention rates watched", dim: "A", w: 2, group: "Image AI", phase: "OPS" },
    { id: "modelIntegrity", text: "Model file hash checked before use; a changed model is refused", dim: "S", w: 2, group: "Image AI", phase: "BLD" },
    { id: "artefactVersions", text: "Model, preparation, thresholds, reference library and templates versioned separately and logged with every result", dim: "G", w: 2, group: "Image AI", phase: "BLD" },
    { id: "refLibrary", text: "Governed reference library: recorded source and licence, de-duplicated, misleading-match warning", dim: "A", w: 1, group: "Image AI", phase: "DES" },
    { id: "sbom", text: "Software bill of materials with pinned, locally stored libraries", dim: "S", w: 1, group: "Image AI", phase: "BLD" },
    // v3.0 provenance ledger (blockchain) safeguards
    { id: "provAnchor", text: "Image, AI result and signed report fingerprints recorded on a ledger kept by several organisations (salted, never the data itself)", dim: "G", w: 2, group: "Provenance ledger", phase: "BLD" },
    { id: "multiEndorse", text: "Each block endorsed by a majority of independent organisations, every record checked against the rules first", dim: "S", w: 2, group: "Provenance ledger", phase: "DES" },
    { id: "radSignature", text: "Reports signed with the radiologist's own key and certificate, separate from the organisations' endorsements; revocation recorded", dim: "G", w: 2, group: "Provenance ledger", phase: "DES" },
    { id: "consentLedger", text: "Consent by purpose, recipient, scope and expiry checked before every access; withdrawals and refusals recorded", dim: "P", w: 2, group: "Provenance ledger", phase: "DES" },
    { id: "cryptoShred", text: "Erasure by destroying a study's key (crypto-shredding), with receipts recalled and the loss of verifiability documented", dim: "P", w: 2, group: "Provenance ledger", phase: "OPS" },
    { id: "keyCustody", text: "Key custody: hardware or smart-card keys, rotation and compromise procedures, node enrolment and removal recorded", dim: "S", w: 2, group: "Provenance ledger", phase: "OPS" },
  ];

  // Controls that only matter when the system has a given feature. Missing ones are "not applicable".
  const IMG = (p) => !!p.imaging && (!!p.imageAI || p.models.includes("ml"));
  const APPLIES = {
    auth: (p) => p.data !== "none" || p.deploy === "ehr",
    roles: (p) => p.data !== "none" || p.deploy === "ehr",
    encryptRest: (p) => p.data !== "none",
    retention: (p) => p.data !== "none",
    rateLimit: (p) => p.deploy !== "browser",
    auditLog: (p) => p.purpose !== "education",
    regClass: (p) => p.purpose !== "education",
    optOut: (p) => p.purpose !== "education",
    rights: (p) => p.data !== "none",
    sharing: (p) => p.data !== "none",
    transfers: (p) => p.data !== "none",
    deidTest: (p) => p.data !== "none",
    privacyNotice: (p) => p.data !== "none" || p.users !== "clinicians",
    // Accuracy safeguards apply to tools that affect care; report checks and critical-result communication apply to imaging tools.
    refStd: (p) => p.purpose !== "education", thresholdSet: (p) => p.purpose !== "education" && !(p.models.length === 1 && p.models[0] === "rules"),
    deferBand: (p) => p.purpose !== "education", sampleSize: (p) => p.purpose !== "education", calibration: (p) => p.purpose !== "education" && !(p.models.length === 1 && p.models[0] === "rules"),
    subgroupAcc: (p) => p.purpose !== "education", localValidation: (p) => p.purpose !== "education", reportStd: (p) => p.purpose !== "education",
    driftMonitor: (p) => p.purpose !== "education", discrepancyReview: (p) => p.imaging && p.purpose !== "education",
    reportCheck: (p) => p.imaging, criticalComm: (p) => p.imaging && p.purpose !== "education",
    // Image AI safeguards apply when an imaging system uses machine learning on the images themselves.
    imgQualityGate: IMG, dicomCheck: IMG, abstention: IMG, patternRules: IMG, heatmapLabel: IMG, evidenceDraft: IMG, criticalConfirm: IMG,
    automationBias: IMG, modelIntegrity: IMG, artefactVersions: IMG, refLibrary: IMG, sbom: IMG,
    // provenance ledger safeguards apply when the system stores records on a blockchain
    provAnchor: (p) => !!p.blockchain, multiEndorse: (p) => !!p.blockchain, radSignature: (p) => !!p.blockchain && !!p.imaging, consentLedger: (p) => !!p.blockchain, cryptoShred: (p) => !!p.blockchain, keyCustody: (p) => !!p.blockchain,
  };

  // Life-cycle phases of the V model: the left arm specifies and builds, the right arm checks each level.
  // Requirements are proven by clinical validation, design by verification testing; build sits at the base.
  const PHASES = [
    { id: "REQ", name: "Requirements", arm: "left", pair: "VAL" },
    { id: "DES", name: "Design", arm: "left", pair: "VER" },
    { id: "BLD", name: "Build", arm: "base" },
    { id: "VER", name: "Verify (testing)", arm: "right", pair: "DES" },
    { id: "VAL", name: "Validate (clinical)", arm: "right", pair: "REQ" },
    { id: "OPS", name: "Operate and monitor", arm: "after" },
  ];

  /* Ethics by Design: the six WHO principles for AI in health, with the safeguards that give evidence for each. */
  const ETHICS_PRINCIPLES = [
    { name: "Protect human autonomy", plain: "People, not machines, stay in control of care decisions; patients can say no.", controls: ["humanSignoff", "optOut", "consent", "explain"] },
    { name: "Promote well-being, safety and the public interest", plain: "The tool does more good than harm and is safe and accurate.", controls: ["valExternal", "valClinical", "hardRules", "safetyCase", "monitor", "localValidation", "criticalComm"] },
    { name: "Ensure transparency, explainability and intelligibility", plain: "People can understand what the tool does, how well it works and why it gave an answer.", controls: ["explain", "modelCard", "privacyNotice", "reportStd"] },
    { name: "Foster responsibility and accountability", plain: "Someone is answerable, mistakes can be traced and people can complain or get redress.", controls: ["owner", "auditLog", "feedback", "coi", "discrepancyReview"] },
    { name: "Ensure inclusiveness and equity", plain: "It works fairly for everyone, whatever their age, sex, ethnicity, disability or language.", controls: ["bias", "eqia", "access", "patientVoice", "subgroupAcc"] },
    { name: "Promote AI that is responsive and sustainable", plain: "It is monitored and improved in use, and its environmental and financial cost is justified.", controls: ["monitor", "feedback", "green", "training", "driftMonitor"] },
  ];

  /* Privacy by Design: the seven UK GDPR principles (Article 5), with the safeguards that give evidence for each. */
  const PRIVACY_PRINCIPLES = [
    { name: "Lawfulness, fairness and transparency", plain: "A legal reason to use the data, used in ways people would expect, and explained to them.", controls: ["dpia", "privacyNotice", "consent"] },
    { name: "Purpose limitation", plain: "Data is used only for the purpose people were told about.", controls: ["dpia", "sharing"] },
    { name: "Data minimisation", plain: "Only the data really needed is collected.", controls: ["minimise", "pseudo"] },
    { name: "Accuracy", plain: "Data is kept correct and up to date, and people can correct it.", controls: ["rights", "monitor"] },
    { name: "Storage limitation", plain: "Data is kept no longer than needed, then deleted.", controls: ["retention"] },
    { name: "Integrity and confidentiality (security)", plain: "Data is protected against loss, theft and misuse.", controls: ["encryptRest", "https", "roles", "auth", "deidTest", "transfers"] },
    { name: "Accountability", plain: "The organisation can show how it complies.", controls: ["dpia", "owner", "auditLog", "rights"] },
  ];

  /* AI threats. `when` says which systems the threat applies to. Severity 1-5 (impact on patients or data). */
  const AI_THREATS = [
    { id: "LLM01", name: "Prompt injection", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm"), sev: 5,
      what: "Hidden or crafted instructions in a message, document or web page make the model ignore its rules.",
      controls: ["inputCheck", "hardRules", "humanSignoff"], fix: "Treat all text as untrusted; keep safety rules outside the model; never let model output act without a human check." },
    { id: "LLM02", name: "Sensitive information disclosure", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm") || p.data === "identifiable", sev: 5,
      what: "The system reveals patient details or confidential data in its answers or logs.",
      controls: ["minimise", "roles", "inputCheck"], fix: "Do not put identifiable data into prompts or training; filter outputs; restrict who can query." },
    { id: "LLM03", name: "Supply-chain weakness", src: "OWASP LLM Top 10 (2025)", when: () => true, sev: 3,
      what: "A third-party model, library or dataset is outdated, tampered with or has a hidden flaw.",
      controls: ["supplier", "patching", "versioning"], fix: "Keep a software bill of materials, pin versions, patch quickly and check sources." },
    { id: "LLM04", name: "Data and model poisoning", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("ml") || p.models.includes("llm"), sev: 4,
      what: "Bad or manipulated training data teaches the model wrong patterns.",
      controls: ["valExternal", "monitor", "versioning"], fix: "Control and document training data; validate on independent data; monitor for sudden changes." },
    { id: "LLM05", name: "Improper output handling", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm") || p.agentic, sev: 4,
      what: "Model output is passed straight into another system (record, order, web page) without checks.",
      controls: ["inputCheck", "humanSignoff"], fix: "Validate and escape output before any other system uses it." },
    { id: "LLM06", name: "Excessive agency", src: "OWASP LLM Top 10 (2025)", when: (p) => p.agentic, sev: 5,
      what: "The agent can take actions (send messages, write orders, change records) beyond what is safe.",
      controls: ["humanSignoff", "roles", "auditLog"], fix: "Give the agent the fewest permissions possible and require approval for any action." },
    { id: "LLM07", name: "System prompt leakage", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm"), sev: 2,
      what: "Hidden instructions are revealed, exposing internal rules or secrets.",
      controls: ["inputCheck"], fix: "Never put passwords or keys in prompts; assume prompts can be read." },
    { id: "LLM08", name: "Vector and embedding weaknesses", src: "OWASP LLM Top 10 (2025)", when: (p) => p.rag, sev: 3,
      what: "The document store used for retrieval leaks data or is filled with misleading documents.",
      controls: ["roles", "supplier", "inputCheck"], fix: "Control who can add documents; apply access rights to retrieval." },
    { id: "LLM09", name: "Misinformation (confident but wrong answers)", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm"), sev: 5,
      what: "The model invents facts or references that sound right.",
      controls: ["explain", "humanSignoff", "valClinical", "uncertainty"], fix: "Ground answers in checked sources, show sources and keep a clinician in the loop." },
    { id: "LLM10", name: "Unbounded consumption", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm") && p.deploy !== "browser", sev: 2,
      what: "Floods of requests run up costs or take the service down.",
      controls: ["rateLimit", "monitor"], fix: "Rate limits, quotas and cost alerts." },
    { id: "ML-EV", name: "Evasion (adversarial input)", src: "Classic ML attack (MITRE ATLAS)", when: (p) => p.models.includes("ml"), sev: 3,
      what: "Inputs are nudged so the model gives a chosen answer, e.g. to gain or avoid a referral.",
      controls: ["inputCheck", "uncertainty", "hardRules"], fix: "Check inputs are clinically plausible; keep hard rules independent of the model." },
    { id: "ML-EX", name: "Model extraction and inversion", src: "Classic ML attack (MITRE ATLAS)", when: (p) => p.models.includes("ml") && p.deploy !== "browser", sev: 2,
      what: "Repeated queries copy the model or recover details of the training data.",
      controls: ["rateLimit", "auth", "pseudo"], fix: "Limit queries, require log-in for bulk use, train on pseudonymised data." },
    { id: "ML-DR", name: "Silent performance drift", src: "Model risk (NIST AI RMF)", when: (p) => p.models.includes("ml") || p.models.includes("llm"), sev: 4,
      what: "Patients, tests or coding change over time, so accuracy falls without anyone noticing.",
      controls: ["monitor", "valExternal"], fix: "Monitor performance and input data monthly; set a threshold that triggers review." },
    { id: "AUTO", name: "Automation bias", src: "Human factors", when: (p) => p.purpose !== "education", sev: 4,
      what: "Busy staff accept the tool's answer without checking, even when it is wrong.",
      controls: ["explain", "training", "uncertainty", "humanSignoff"], fix: "Show reasons and uncertainty, train users, audit agreement rates." },
  ];

  /* Cyber threats to the service around the AI. Controls map to the five Cyber Essentials controls and more.
   * needsData: only applies when the system holds patient data; sevNoData: lower impact when it holds none
   * (an attacker could still deface or tamper with the tool, but no records can be stolen). */
  const CYBER_THREATS = [
    { id: "RANS", name: "Ransomware", sev: 5, likely: 4, controls: ["patching", "backups", "auth", "incidentPlan"],
      what: "Malicious software encrypts systems and data and demands payment; services stop." },
    { id: "PHISH", name: "Phishing and stolen passwords", sev: 4, sevNoData: 2, likely: 5, controls: ["auth", "training", "roles"],
      what: "Staff are tricked into giving passwords, which are then used to log in." },
    { id: "BRUTE", name: "Password guessing (brute force / credential stuffing)", sev: 4, sevNoData: 2, likely: 4, controls: ["auth", "rateLimit", "auditLog"],
      what: "Automated tools try many passwords or leaked username-password pairs." },
    { id: "VULN", name: "Unpatched software exploited", sev: 4, likely: 4, controls: ["patching", "supplier", "pentest"],
      what: "Attackers use a known flaw in software that has not been updated." },
    { id: "INSIDER", name: "Insider misuse (snooping on records)", needsData: true, sev: 4, likely: 3, controls: ["roles", "auditLog", "training"],
      what: "An authorised user looks at or copies records they have no reason to see." },
    { id: "DDOS", name: "Denial of service", sev: 3, likely: 3, controls: ["rateLimit", "fallback", "monitor"],
      what: "Floods of traffic make the service unavailable." },
    { id: "SUPPLY", name: "Supplier compromise", sev: 4, likely: 3, controls: ["supplier", "incidentPlan", "roles"],
      what: "A software or IT supplier is breached and used as a route in (as in recent attacks on NHS suppliers)." },
    { id: "EXFIL", name: "Data exfiltration", needsData: true, sev: 5, likely: 3, controls: ["encryptRest", "auditLog", "roles", "minimise"],
      what: "Large amounts of data are copied out of the organisation." },
  ];

  /* Clinical-safety hazards for the risk register (severity and likelihood 1-5, before controls). */
  const HAZARDS = [
    { id: "H1", name: "Wrong or misleading output leads to harm", sev: 4, likely: 3, controls: ["valExternal", "valClinical", "hardRules", "humanSignoff"], when: (p) => p.purpose !== "education" },
    { id: "H2", name: "A red-flag or emergency is missed", sev: 5, likely: 2, controls: ["hardRules", "valClinical", "uncertainty"], when: (p) => ["triage", "monitoring", "treatment"].includes(p.purpose) },
    { id: "H3", name: "Unfair performance for some patient groups", sev: 4, likely: 3, controls: ["bias", "valExternal", "patientVoice"], when: (p) => p.models.includes("ml") || p.models.includes("llm") },
    { id: "H4", name: "Over-reliance on the tool (automation bias)", sev: 4, likely: 3, controls: ["explain", "training", "humanSignoff"], when: (p) => p.purpose !== "education" },
    { id: "H5", name: "Tool unavailable when needed", sev: 3, likely: 3, controls: ["fallback", "monitor", "backups"], when: () => true },
    { id: "H6", name: "Accuracy falls over time (drift)", sev: 4, likely: 3, controls: ["monitor", "valExternal"], when: (p) => p.models.includes("ml") || p.models.includes("llm") },
    { id: "H7", name: "Personal data breach", sev: 4, likely: 2, controls: ["minimise", "encryptRest", "auth", "roles", "https"], when: (p) => p.data !== "none" },
    { id: "H8", name: "Wrong medicine or dose suggested", sev: 5, likely: 2, controls: ["hardRules", "humanSignoff", "valClinical"], when: (p) => p.purpose === "treatment" },
    { id: "H9", name: "Patient misunderstands advice and delays care", sev: 4, likely: 3, controls: ["explain", "consent", "patientVoice", "hardRules"], when: (p) => p.users !== "clinicians" },
    { id: "H10", name: "Agent takes an unsafe action on its own", sev: 5, likely: 2, controls: ["humanSignoff", "roles", "auditLog"], when: (p) => p.agentic },
    // Added from Makhanya (2024), risk management in the era of technological advancements: obsolescence, regulatory change, IoT and blockchain risks.
    { id: "H11", name: "Software, model or device goes out of date or loses support", sev: 3, likely: 3, controls: ["lifecycle", "patching", "supplier", "versioning"], when: () => true },
    { id: "H12", name: "Falls out of line with a new law, standard or guidance", sev: 3, likely: 3, controls: ["owner", "regClass", "dpia", "safetyCase"], when: () => true },
    { id: "H13", name: "Connected medical device or sensor is tampered with or fails", sev: 5, likely: 2, controls: ["auth", "patching", "pentest", "fallback", "monitor"], when: (p) => p.iot },
    { id: "H14", name: "Personal data written to a blockchain cannot be corrected or erased", sev: 4, likely: 3, controls: ["minimise", "pseudo", "dpia", "rights", "cryptoShred"], when: (p) => p.blockchain },
    // Radiology hazards (Accuracy by Design)
    { id: "R1", name: "Wrong side or wrong patient in a radiology report", sev: 5, likely: 2, controls: ["reportCheck", "humanSignoff", "auditLog"], when: (p) => p.imaging },
    { id: "R2", name: "Critical finding not communicated in time", sev: 5, likely: 3, controls: ["criticalComm", "reportCheck", "auditLog"], when: (p) => p.imaging && p.purpose !== "education" },
    { id: "R3", name: "AI misses findings on some scanners, sites or patient groups", sev: 4, likely: 3, controls: ["subgroupAcc", "localValidation", "driftMonitor"], when: (p) => p.imaging && (p.models.includes("ml") || p.models.includes("llm")) },
    { id: "R4", name: "AI-radiologist disagreement not resolved before the report is released", sev: 4, likely: 3, controls: ["discrepancyReview", "deferBand", "auditLog"], when: (p) => p.imaging && p.purpose !== "education" },
    { id: "R5", name: "Incidental finding released without follow-up advice", sev: 3, likely: 3, controls: ["reportCheck", "criticalComm"], when: (p) => p.imaging },
    { id: "R6", name: "Over-confident AI scores mislead readers (poor calibration)", sev: 4, likely: 3, controls: ["calibration", "deferBand", "explain"], when: (p) => p.imaging && (p.models.includes("ml") || p.models.includes("llm")) },
    { id: "R7", name: "AI-drafted report contains made-up findings or comparisons", sev: 5, likely: 3, controls: ["reportCheck", "humanSignoff", "inputCheck"], when: (p) => p.imaging && p.models.includes("llm") },
    // Image AI hazards (v2.0)
    { id: "R8", name: "Wrong kind of image analysed (lateral, child, photo, rotated or inverted)", sev: 4, likely: 3, controls: ["imgQualityGate", "dicomCheck", "abstention"], when: IMG },
    { id: "R9", name: "Heat map or side misleads the reader", sev: 4, likely: 3, controls: ["heatmapLabel", "humanSignoff", "reportCheck"], when: IMG },
    { id: "R10", name: "False reassurance from a finding the AI did not identify", sev: 5, likely: 3, controls: ["evidenceDraft", "criticalConfirm", "humanSignoff"], when: IMG },
    { id: "R11", name: "Automation bias: drafts accepted without real checking", sev: 4, likely: 4, controls: ["automationBias", "criticalConfirm", "discrepancyReview"], when: IMG },
    { id: "R12", name: "A similar-looking reference case is taken as the diagnosis", sev: 3, likely: 2, controls: ["refLibrary", "explain"], when: IMG },
    { id: "R13", name: "Wrong earlier study used for comparison", sev: 3, likely: 2, controls: ["dicomCheck", "humanSignoff"], when: IMG },
    { id: "R14", name: "Model used outside the population it was trained on", sev: 4, likely: 3, controls: ["abstention", "localValidation", "subgroupAcc"], when: IMG },
    { id: "R15", name: "Silent change to the model, thresholds or reference library", sev: 4, likely: 2, controls: ["modelIntegrity", "artefactVersions", "sbom", "provAnchor"], when: IMG },
    // v3.0 provenance ledger hazards
    { id: "B1", name: "False assurance: a matching fingerprint is read as proof the AI or the report was right", sev: 4, likely: 3, controls: ["explain", "training", "humanSignoff"], when: (p) => !!p.blockchain },
    { id: "B2", name: "Signing or node key lost or stolen", sev: 4, likely: 2, controls: ["keyCustody", "radSignature", "incidentPlan"], when: (p) => !!p.blockchain },
    { id: "B3", name: "Two organisations collude to rewrite the ledger", sev: 4, likely: 1, controls: ["multiEndorse", "auditLog", "keyCustody"], when: (p) => !!p.blockchain },
    { id: "B4", name: "Patients re-identified from ledger metadata (token, times, organisations)", sev: 4, likely: 2, controls: ["minimise", "pseudo", "cryptoShred", "dpia"], when: (p) => !!p.blockchain },
    { id: "B5", name: "Access granted in the moment before a consent withdrawal is recorded", sev: 3, likely: 3, controls: ["consentLedger", "auditLog"], when: (p) => !!p.blockchain },
  ];

  /* Regulations: obligations by jurisdiction. `when` limits an item to systems it applies to;
   * `controls` lists the safeguards that provide evidence for it. */
  /* ---- Risk management extras (Makhanya 2024: knock-on risks, scenarios, control mix, monitoring) ---- */

  // Every safeguard either PREVENTS a problem, DETECTS it, or CORRECTS it afterwards. A good set has all three.
  const CONTROL_TYPE = {};
  ["monitor", "feedback", "uncertainty", "pentest", "auditLog", "bias", "valInternal", "deidTest"].forEach((id) => (CONTROL_TYPE[id] = "detect"));
  ["fallback", "incidentPlan", "backups", "rights", "optOut", "cryptoShred"].forEach((id) => (CONTROL_TYPE[id] = "correct"));
  ["provAnchor", "multiEndorse"].forEach((id) => (CONTROL_TYPE[id] = "detect"));
  const controlType = (id) => CONTROL_TYPE[id] || "prevent";

  // Knock-on (cascading) links: when risk FROM happens it makes risk TO more likely.
  const CASCADES = [
    ["PHISH", "RANS", "a stolen password lets attackers plant ransomware"], ["PHISH", "EXFIL", "a stolen password opens the door to copying data"],
    ["BRUTE", "H7", "a guessed password exposes patient records"], ["VULN", "RANS", "an unpatched weakness is a common way in for ransomware"],
    ["VULN", "H7", "an unpatched weakness can leak data"], ["SUPPLY", "VULN", "a compromised supplier or library brings in weaknesses"],
    ["INSIDER", "H7", "misuse by staff is a data breach"], ["EXFIL", "H7", "copied data is a reportable breach"],
    ["RANS", "H5", "ransomware takes the tool offline"], ["DDOS", "H5", "a flood of traffic takes the tool offline"],
    ["H5", "H2", "while the tool is down, red flags it would catch may be missed"], ["H6", "H1", "falling accuracy means more wrong answers"],
    ["H3", "H1", "unfair performance means wrong answers for some groups"], ["H4", "H1", "over-trust lets wrong answers through unchecked"],
    ["H1", "H9", "a wrong answer can lead a patient to delay care"], ["H11", "VULN", "unsupported software stops getting security fixes"],
    ["H11", "H6", "an old model is not updated as patients and practice change"], ["H13", "H2", "a failed sensor can hide a deterioration"],
    ["H13", "H5", "a tampered device can take the service down"], ["H14", "H12", "data that cannot be erased breaks data protection law"],
    ["H7", "H12", "a breach brings regulator action and loss of trust"],
    ["LLM01", "LLM02", "a hidden instruction can make the AI reveal private data"], ["LLM01", "H10", "a hidden instruction can make an agent act unsafely"],
    ["LLM01", "LLM06", "injected instructions exploit any extra powers the AI has"], ["LLM02", "H7", "leaked data is a breach"],
    ["LLM06", "H10", "too much power lets the agent take harmful actions"], ["LLM04", "H1", "poisoned data teaches the AI wrong answers"],
    ["LLM09", "H1", "made-up but confident answers mislead users"], ["LLM03", "VULN", "an unsafe model or library brings in weaknesses"],
    ["ML-DR", "H6", "shifts in the data reduce accuracy"], ["AUTO", "H4", "people stop checking the AI's answers"],
    ["ML-EV", "H1", "tricked inputs produce wrong answers"],
    ["R1", "H1", "a wrong-side report can lead to the wrong treatment"], ["R3", "H2", "a missed finding on a weak scanner can be an emergency"],
    ["R3", "H3", "poorer accuracy for some sites or groups is unfair"], ["R4", "R2", "an unresolved disagreement delays telling the team"],
    ["R6", "H4", "confident-looking scores make readers stop checking"], ["R7", "R1", "made-up text can put findings on the wrong side or patient"],
    ["H6", "R3", "drift often starts on one scanner or site"], ["LLM09", "R7", "made-up answers become made-up report text"],
    ["R8", "R14", "an image the model was not built for gives confident nonsense"], ["R10", "R2", "a missed critical finding is not communicated"],
    ["R11", "R10", "unchecked drafts let false reassurance through"], ["R9", "R1", "a misleading heat map can put a finding on the wrong side"],
    ["R15", "R3", "an unnoticed model change can lower accuracy everywhere"],
  ];

  // "What if?" scenarios for stress testing: each makes some risks more likely; a buffer safeguard softens the blow by one step.
  const SCENARIOS = [
    { id: "cloud", name: "Hosting or cloud provider goes down for a day", bump: { H5: 2, H2: 1, DDOS: 1 }, buffer: ["fallback", "backups"] },
    { id: "ransom", name: "Ransomware hits the hospital network", bump: { RANS: 2, H5: 2, H7: 1, EXFIL: 1 }, buffer: ["backups", "incidentPlan"] },
    { id: "drift", name: "Patients change (new hospital, new population or new test kit)", bump: { H6: 2, H1: 1, H3: 1, "ML-DR": 2, R3: 2 }, buffer: ["monitor", "valExternal", "driftMonitor"] },
    { id: "scanner", name: "A scanner software update or a new X-ray machine arrives", bump: { R3: 2, H6: 2, R6: 1, H2: 1 }, buffer: ["driftMonitor", "localValidation"] },
    { id: "law", name: "A new law or rule comes in (for example EU AI Act high-risk duties)", bump: { H12: 2, H14: 1 }, buffer: ["owner", "regClass"] },
    { id: "staff", name: "The main developer or safety officer leaves", bump: { H11: 2, H5: 1, H12: 1, H6: 1 }, buffer: ["modelCard", "versioning"] },
    { id: "surge", name: "Demand doubles (winter pressures or a pandemic)", bump: { H4: 1, H5: 1, DDOS: 1, LLM10: 1 }, buffer: ["rateLimit", "fallback"] },
  ];

  // Key risk indicators: an early-warning sign to watch, the person who watches it, and how often it is reviewed.
  const KRI = {
    B2: ["Signing certificates revoked or node keys rotated after a suspected loss", "any one unplanned rotation", "Information security lead"],
    B3: ["Fork alarms or blocks refused by the auditor's node", "any one", "Independent auditor"],
    B5: ["Accesses granted within one block of a consent withdrawal for the same study", "any one", "Data protection officer"],
    H1: ["Share of AI answers changed by clinicians, from the audit of signed-off cases", "above 10% in a month", "Clinical safety officer"],
    H2: ["Red-flag cases the AI did not flag, from incident reports and case review", "any one case", "Clinical safety officer"],
    H3: ["Gap in sensitivity between patient groups at each re-test", "10 points or more", "Clinical lead"],
    H4: ["Share of AI answers accepted with no change or comment", "above 95% (a sign nobody is checking)", "Clinical lead"],
    H5: ["Hours the tool was unavailable", "more than 4 hours in a month", "IT service owner"],
    H6: ["Accuracy on the latest month of cases compared with launch", "a drop of 5 points or more", "Data science lead"],
    H7: ["Data protection incidents and near-misses logged", "any one incident", "Data protection officer"],
    H8: ["Medicine or dose suggestions overridden by pharmacists", "any unsafe suggestion", "Clinical safety officer"],
    H9: ["Patient complaints or delays linked to the tool's advice", "any one case", "Patient safety lead"],
    H10: ["Agent actions stopped by a human or a safety rule", "any action that should not have been attempted", "Clinical safety officer"],
    H11: ["Components past end of support, from the software bill of materials", "any one component", "Technical lead"],
    H12: ["New laws, standards or guidance not yet reviewed", "any older than 3 months", "Governance lead"],
    H13: ["Device faults, offline sensors or unexpected readings", "any device offline for over 1 hour", "Medical devices lead"],
    H14: ["Requests to correct or erase data that could not be met", "any one request", "Data protection officer"],
    R1: ["Reports corrected for side or patient errors (addenda), from the report check and audit trail", "any one case", "Clinical director of radiology"],
    R2: ["Critical results without a recorded acknowledgement within the local time limit", "any one case", "Radiology safety lead"],
    R3: ["Sensitivity by site, scanner, sex and age group (accuracy monitor, tile R3)", "any group 10 points below overall", "AI lead radiologist"],
    R4: ["AI-radiologist disagreements still open after 24 hours", "any critical one", "AI lead radiologist"],
    R5: ["Incidental findings released without follow-up advice", "more than 2% of audited reports", "Radiology quality lead"],
    R6: ["Calibration error of the AI scores on the latest month", "above 0.05", "Data science lead"],
    R7: ["AI-drafted reports changed for made-up content", "any one case", "Clinical safety officer"],
    R8: ["Images refused or warned at the quality gate, by reason (tile I)", "a sudden rise in any one reason", "Radiology safety lead"],
    R9: ["Drafts where the radiologist changed the side of a finding (tile R5)", "any one case", "AI lead radiologist"],
    R10: ["Critical findings confirmed present that the AI had not identified (tile R5)", "any one case", "Clinical safety officer"],
    R11: ["Share of AI drafts accepted unchanged (tile R5)", "above 90% over 10 or more drafts", "Clinical lead"],
    R12: ["Complaints or discrepancies linked to similar-case suggestions", "any one case", "AI lead radiologist"],
    R13: ["Prior comparisons refused for mismatched views or quality", "rising month on month", "Radiology quality lead"],
    R14: ["Abstention rate for unfamiliar images (tile R5)", "above 20% in a month, or a sudden change", "Data science lead"],
    R15: ["Model, threshold or library hash checks failed at start-up", "any one failure", "Technical lead"],
    cyber: ["Security alerts and failed log-ins from the monitoring tools", "more than 5 failed log-ins an hour for one account", "IT security lead"],
    ai: ["Blocked or suspicious prompts and outputs in the AI logs", "any successful bypass", "AI safety lead"],
    code: ["Findings from automatic code and package checks on each release", "any high finding", "Technical lead"],
    accuracy: ["Accuracy release gates re-run on the latest month of confirmed cases (tile R3)", "any gate failed", "AI lead radiologist"],
  };

  /* ---- AI components (models, products, suppliers) checked against the AI Incident Database ---- */
  // Each entry: a name a user might type or that code reveals -> the words searched in incident titles and organisations.
  const AI_COMPONENTS = [
    { name: "OpenAI (ChatGPT, GPT models)", match: /openai|chat ?gpt|\bgpt[-\s]?\d|\bo[134]-|whisper/i, terms: ["ChatGPT", "OpenAI", "GPT-4", "GPT-4o", "GPT-5"] },
    { name: "Google (Gemini)", match: /gemini|bard|vertex|google[-_ ]?gen(erative)?ai|palm/i, terms: ["Gemini", "Bard", "Med-PaLM"] },
    { name: "Anthropic (Claude)", match: /anthropic|claude/i, terms: ["Claude", "Anthropic"] },
    { name: "Microsoft (Copilot, Azure OpenAI)", match: /copilot|azure[-_ ]?openai|microsoft/i, terms: ["Copilot", "Bing Chat", "Azure OpenAI"] },
    { name: "Meta (Llama)", match: /\bllama|meta[-_ ]?ai/i, terms: ["Llama", "Meta AI"] },
    { name: "xAI (Grok)", match: /\bgrok|\bxai\b/i, terms: ["Grok", "xAI"] },
    { name: "Mistral AI", match: /mistral/i, terms: ["Mistral"] },
    { name: "DeepSeek", match: /deepseek/i, terms: ["DeepSeek"] },
    { name: "Hugging Face models", match: /hugging ?face|transformers|huggingface_hub/i, terms: ["Hugging Face"] },
    { name: "Amazon (Bedrock, Alexa)", match: /bedrock|amazon|alexa/i, terms: ["Bedrock", "Alexa", "Amazon"] },
    { name: "Nuance / DAX (clinical dictation)", match: /nuance|\bdax\b/i, terms: ["Nuance", "DAX"] },
    { name: "Character.AI", match: /character\.?ai/i, terms: ["Character.AI", "Character AI"] },
    { name: "Facial recognition", match: /face_recognition|deepface|facial recognition|insightface/i, terms: ["facial recognition"] },
    { name: "Voice cloning / synthetic speech", match: /elevenlabs|voice clon|text.to.speech|\btts\b/i, terms: ["ElevenLabs", "voice clon", "synthetic audio"] },
    { name: "Medical imaging AI (radiology)", match: /radiolog|x-?ray ai|imaging ai|\bcxr\b|chest x-?ray|\bpacs\b|mammogra/i, terms: ["radiology", "X-ray", "medical imaging", "mammogra"] },
  ];
  // Signs in project code that an AI component is used (package names, imports and model names).
  const CODE_AI_SIGNALS = [
    [/^\s*(openai|tiktoken)\b|import openai|from openai|["']gpt-[34o5]/im, "OpenAI (ChatGPT, GPT models)"],
    [/google-generativeai|google-genai|from google import genai|import google\.generativeai|vertexai|["']gemini-/im, "Google (Gemini)"],
    [/^\s*anthropic\b|import anthropic|from anthropic|["']claude-/im, "Anthropic (Claude)"],
    [/azure-ai-openai|AzureOpenAI|azure\.ai\.openai/im, "Microsoft (Copilot, Azure OpenAI)"],
    [/llama[-_]cpp|llama-index|["']meta-llama\/|ollama/im, "Meta (Llama)"],
    [/^\s*mistralai\b|from mistralai|["']mistral-/im, "Mistral AI"],
    [/deepseek/im, "DeepSeek"],
    [/^\s*(transformers|huggingface[-_]hub|sentence-transformers)\b|from transformers|from huggingface_hub/im, "Hugging Face models"],
    [/bedrock-runtime|langchain[-_]aws/im, "Amazon (Bedrock, Alexa)"],
    [/^\s*(face[-_]recognition|deepface|insightface)\b|import face_recognition|from deepface/im, "Facial recognition"],
    [/^\s*elevenlabs\b|from elevenlabs/im, "Voice cloning / synthetic speech"],
    [/openai-whisper|import whisper/im, "OpenAI (ChatGPT, GPT models)"],
  ];
  // Kind of harm (MIT risk domain) -> the Trust-Sentinel risks it makes more likely.
  const DOMAIN_RISKS = {
    "Misinformation": ["H1", "H9", "LLM09"],
    "AI system safety, failures and limitations": ["H1", "H6", "H10"],
    "Malicious actors and misuse": ["LLM01", "PHISH", "LLM06"],
    "Privacy and security": ["H7", "LLM02", "EXFIL"],
    "Discrimination and toxicity": ["H3"],
    "Human-computer interaction": ["H4", "H9"],
    "Socioeconomic and environmental harms": ["H12"],
  };

  const REGULATIONS = {
    UK: { name: "United Kingdom", items: [
      { law: "UK GDPR and Data Protection Act 2018", duty: "Lawful basis for processing health data, a DPIA for high-risk processing, and breach reports to the ICO within 72 hours when required.", controls: ["dpia", "minimise", "incidentPlan"], when: (p) => p.data !== "none", url: "https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/" },
      { law: "UK Medical Devices Regulations 2002 (MHRA): software and AI as a medical device", duty: "Decide whether the tool is a medical device by its intended purpose; if so, classify it, keep technical documentation and register it before clinical use.", controls: ["regClass", "valClinical", "safetyCase", "modelCard"], when: (p) => p.purpose !== "education", url: "https://www.gov.uk/government/publications/software-and-artificial-intelligence-ai-as-a-medical-device" },
      { law: "NHS clinical safety standards DCB0129 (manufacturer) and DCB0160 (deploying organisation)", duty: "Clinical risk management with a clinical safety officer, hazard log and safety case.", controls: ["safetyCase", "owner"], when: (p) => p.purpose !== "education", url: "https://digital.nhs.uk/data-and-information/information-standards/governance/latest-activity/standards-and-collections/dcb0129-clinical-risk-management-its-application-in-the-manufacture-of-health-it-systems" },
      { law: "NHS Digital Technology Assessment Criteria (DTAC)", duty: "Evidence on clinical safety, data protection, technical security, interoperability and usability before NHS adoption.", controls: ["safetyCase", "dpia", "pentest", "auth"], when: () => true, url: "https://transform.england.nhs.uk/key-tools-and-info/digital-technology-assessment-criteria-dtac/" },
      { law: "Data Security and Protection Toolkit (DSPT)", duty: "Annual self-assessment against the NHS data security standards for organisations with access to NHS patient data.", controls: ["training", "patching", "backups", "incidentPlan"], when: (p) => p.data !== "none", url: "https://www.dsptoolkit.nhs.uk/" },
      { law: "Royal College of Radiologists (RCR): reporting standards and communication of critical, urgent and unexpected significant findings", duty: "Reports must answer the clinical question; critical findings are communicated directly and urgently, and unexpected significant findings (such as suspected cancer) need a fail-safe alert with acknowledgement.", controls: ["criticalComm", "reportCheck", "discrepancyReview", "auditLog"], when: (p) => p.imaging && p.purpose !== "education", url: "https://www.rcr.ac.uk/our-services/all-our-publications/clinical-radiology-publications/" },
      { law: "Cyber Essentials (NCSC)", duty: "Five basic controls: firewalls, secure configuration, user access control, malware protection and security update management.", controls: ["patching", "auth", "roles"], when: () => true, url: "https://www.ncsc.gov.uk/cyberessentials/overview" },
    ] },
    EU: { name: "European Union", items: [
      { law: "EU AI Act", duty: "AI that is a medical device needing third-party conformity assessment is classed as high-risk: risk management, data governance, technical documentation, logging, transparency, human oversight, accuracy and cybersecurity.", controls: ["safetyCase", "modelCard", "auditLog", "humanSignoff", "explain", "valExternal", "localValidation", "driftMonitor"], when: (p) => p.purpose !== "education", url: "https://eur-lex.europa.eu/eli/reg/2024/1689/oj" },
      { law: "EU AI Act transparency duties", duty: "People must be told when they are talking to an AI system such as a chatbot.", controls: ["consent"], when: (p) => p.models.includes("llm") && p.users !== "clinicians", url: "https://eur-lex.europa.eu/eli/reg/2024/1689/oj" },
      { law: "EU Medical Device Regulation (MDR 2017/745)", duty: "Software intended for diagnosis or treatment decisions is usually class IIa or higher (Rule 11) and needs CE marking through a notified body.", controls: ["regClass", "valClinical", "safetyCase"], when: (p) => p.purpose !== "education", url: "https://eur-lex.europa.eu/eli/reg/2017/745/oj" },
      { law: "EU GDPR", duty: "Health data is special-category data: lawful basis and condition, DPIA, data minimisation and breach notification within 72 hours.", controls: ["dpia", "minimise", "encryptRest", "incidentPlan"], when: (p) => p.data !== "none", url: "https://eur-lex.europa.eu/eli/reg/2016/679/oj" },
      { law: "NIS2 Directive", duty: "Healthcare providers are covered entities: cyber risk management and incident reporting.", controls: ["incidentPlan", "patching", "supplier", "backups"], when: (p) => p.deploy !== "browser", url: "https://eur-lex.europa.eu/eli/dir/2022/2555/oj" },
    ] },
    US: { name: "United States", items: [
      { law: "HIPAA Privacy and Security Rules", duty: "Administrative, physical and technical safeguards for protected health information; breach notification without unreasonable delay and within 60 days.", controls: ["auth", "roles", "auditLog", "encryptRest", "https", "incidentPlan"], when: (p) => p.data !== "none", url: "https://www.hhs.gov/hipaa/for-professionals/security/index.html" },
      { law: "FDA: AI-enabled device software functions", duty: "Device software needs the right marketing pathway; a predetermined change control plan (PCCP) lets a model be updated within agreed limits.", controls: ["regClass", "valClinical", "monitor", "versioning"], when: (p) => p.purpose !== "education", url: "https://www.fda.gov/medical-devices/software-medical-device-samd/artificial-intelligence-and-machine-learning-software-medical-device" },
      { law: "ACR Practice Parameter for Communication of Diagnostic Imaging Findings", duty: "Findings that need urgent or unexpected action are communicated directly to the right clinician, in time, and the communication is documented.", controls: ["criticalComm", "auditLog"], when: (p) => p.imaging && p.purpose !== "education", url: "https://www.acr.org/Clinical-Resources/Practice-Parameters-and-Technical-Standards" },
      { law: "NIST AI Risk Management Framework (AI RMF 1.0) and Generative AI Profile", duty: "Voluntary framework: Govern, Map, Measure and Manage AI risks.", controls: ["owner", "safetyCase", "monitor", "bias"], when: () => true, url: "https://www.nist.gov/itl/ai-risk-management-framework" },
    ] },
    INT: { name: "International standards", items: [
      { law: "ISO/IEC 42001:2023 AI management systems", duty: "An organisation-wide management system for responsible AI: policy, roles, risk assessment, impact assessment and continual improvement.", controls: ["owner", "training", "feedback", "monitor"], when: () => true, url: "https://www.iso.org/standard/81230.html" },
      { law: "ISO/IEC 23894:2023 AI risk management", duty: "Guidance on identifying, assessing and treating AI-specific risks.", controls: ["safetyCase", "monitor"], when: () => true, url: "https://www.iso.org/standard/77304.html" },
      { law: "ISO 14971:2019 and IEC 62304", duty: "Risk management and software life-cycle processes for medical device software.", controls: ["safetyCase", "versioning", "valInternal"], when: (p) => p.purpose !== "education", url: "https://www.iso.org/standard/72704.html" },
      { law: "ISO/IEC 27001:2022 information security", duty: "An information security management system with risk-based controls.", controls: ["patching", "roles", "backups", "incidentPlan"], when: () => true, url: "https://www.iso.org/standard/27001" },
      { law: "Image analysis and AI-drafted reports: software as a medical device (CDSCO in India, MHRA in the UK, EU MDR and the EU AI Act)", duty: "Reading images and drafting reports moves a tool towards software as a medical device. A research disclaimer alone does not settle this: before a clinical pilot, document the intended purpose, risk management file, clinical evaluation plan, usability evidence, cybersecurity file and post-market monitoring plan for each country.", controls: ["regClass", "safetyCase", "valClinical", "abstention", "criticalConfirm", "modelIntegrity", "artefactVersions"], when: IMG, url: "https://www.who.int/publications/i/item/9789240078871" },
      { law: "Reporting standards for imaging AI studies: CLAIM (2024 update), STARD-AI, TRIPOD+AI", duty: "Accuracy studies state the reference standard, the test population, sample size and confidence intervals, subgroup results and how failures were analysed.", controls: ["reportStd", "refStd", "sampleSize", "subgroupAcc"], when: (p) => p.purpose !== "education", url: "https://pubs.rsna.org/page/ai/claim" },
      { law: "WHO guidance on ethics and governance of AI for health", duty: "Six principles: autonomy, safety and well-being, transparency, accountability, equity and sustainability.", controls: ["humanSignoff", "explain", "bias", "owner"], when: () => true, url: "https://www.who.int/publications/i/item/9789240029200" },
    ] },
    IN: { name: "India", items: [
      { law: "Medical Devices Rules 2017 (CDSCO): software as a medical device", duty: "Software intended for diagnosis is a medical device. It is classed by risk (A to D) and needs a licence or registration from CDSCO, with performance evidence and post-market surveillance, before it is sold or used for diagnosis.", controls: ["regClass", "localValidation", "safetyCase", "modelCard", "driftMonitor"], when: (p) => p.purpose !== "education", url: "https://cdsco.gov.in/opencms/opencms/en/Medical-Device-Diagnostics/" },
      { law: "Digital Personal Data Protection Act 2023 and DPDP Rules 2025", duty: "A clear notice and consent (or another lawful use) before processing personal data, reasonable security safeguards and limits on how long data is kept. A breach must be reported without delay to the people affected and the Data Protection Board, with a detailed report to the Board within 72 hours. The Rules were notified in November 2025 and most duties apply 18 months later (from May 2027), so plan for them now.", controls: ["consent", "privacyNotice", "encryptRest", "retention", "incidentPlan", "minimise"], when: (p) => p.data !== "none", url: "https://www.meity.gov.in/data-protection-framework" },
      { law: "ICMR Ethical Guidelines for Application of AI in Biomedical Research and Healthcare (2023)", duty: "Ethics committee review, human oversight, safety and accuracy shown in Indian settings, fairness across groups, data privacy and clear accountability for AI used in research or care.", controls: ["owner", "humanSignoff", "localValidation", "bias", "subgroupAcc", "explain"], when: () => true, url: "https://www.icmr.gov.in/ethical-guidelines" },
      { law: "Ayushman Bharat Digital Mission (ABDM) Health Data Management Policy", duty: "If the tool links to ABHA health IDs or shares health records through ABDM, data may move only with the person's consent and under ABDM's security and audit rules.", controls: ["consent", "roles", "auditLog", "sharing"], when: (p) => p.data !== "none", url: "https://abdm.gov.in/" },
      { law: "CERT-In Directions (April 2022) under the IT Act 2000", duty: "Report specified cyber incidents to CERT-In within 6 hours of noticing them, keep system logs for 180 days within India, and synchronise system clocks.", controls: ["incidentPlan", "auditLog", "monitor"], when: (p) => p.deploy !== "browser", url: "https://www.cert-in.org.in/" },
      { law: "PC-PNDT Act 1994 (pre-conception and pre-natal diagnostic techniques)", duty: "Any imaging AI used with obstetric ultrasound must never reveal or infer the sex of the fetus, and ultrasound use must keep the records the Act requires.", controls: ["hardRules", "auditLog"], when: (p) => p.imaging, url: "https://www.indiacode.nic.in/handle/123456789/1964" },
    ] },
  };

  /* Example AI systems. The settings describe each public demo as the author built it; edit them to match a real deployment.
   * purpose: education | triage | monitoring | treatment;  users: patients | clinicians | both
   * models: rules / ml / llm;  data: none | pseudonymised | identifiable;  deploy: browser | server | ehr */
  const PROFILES = {
    "RadSentinel report safety agent (this app, research prototype)": { purpose: "triage", users: "clinicians", models: ["rules", "ml"], data: "none", deploy: "browser", imaging: true, imageAI: true, blockchain: true, agentic: false, rag: false,
      controls: ["valInternal", "explain", "humanSignoff", "modelCard", "versioning", "feedback", "hardRules", "uncertainty", "auditLog", "https", "minimise", "pseudo", "consent",
        "reportCheck", "deferBand", "criticalComm", "thresholdSet", "calibration", "subgroupAcc", "sampleSize", "discrepancyReview",
        "imgQualityGate", "dicomCheck", "abstention", "patternRules", "heatmapLabel", "evidenceDraft", "criticalConfirm", "automationBias", "modelIntegrity", "artefactVersions", "refLibrary", "sbom",
        "provAnchor", "multiEndorse", "radSignature", "consentLedger", "cryptoShred"] },
    "Example: chest X-ray AI triage in a public hospital (made-up)": { purpose: "triage", users: "clinicians", models: ["ml"], components: ["Medical imaging AI (radiology)"], data: "identifiable", deploy: "ehr", imaging: true, agentic: false, rag: false,
      controls: ["valInternal", "https", "auth", "roles", "patching", "thresholdSet", "regClass"] },
    "Example: large language model that drafts radiology reports (made-up)": { purpose: "triage", users: "clinicians", models: ["llm"], components: ["OpenAI (ChatGPT, GPT models)"], data: "identifiable", deploy: "server", imaging: true, agentic: false, rag: true,
      controls: ["https", "consent", "auth", "patching"] },
    "Trust-Sentinel comparison: SpA-Sentinel (not imaging)": { purpose: "triage", users: "both", models: ["rules", "ml"], data: "none", deploy: "server", imaging: false, agentic: false, rag: false,
      controls: ["valInternal", "explain", "humanSignoff", "modelCard", "versioning", "feedback", "hardRules", "uncertainty", "consent", "https", "minimise", "pseudo", "patching"] },
  };


  const api = { AI_COMPONENTS, CODE_AI_SIGNALS, DOMAIN_RISKS, CONTROL_TYPE, controlType, CASCADES, SCENARIOS, KRI, DIMENSIONS, CONTROLS, APPLIES, PHASES, ETHICS_PRINCIPLES, PRIVACY_PRINCIPLES, AI_THREATS, CYBER_THREATS, HAZARDS, REGULATIONS, PROFILES };
  global.TSKnowledge = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
