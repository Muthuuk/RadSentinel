/* rad_samples.js - made-up radiology reports and AI outputs for demonstration and testing.
 * No real patients: every name and number is invented, and the identity numbers are test values.
 * Each example plants one or more typical errors so the report check has something to find. */
(function (global) {
  "use strict";
  const REPORTS = {
    "Normal chest X-ray (no problems)": {
      ctx: { exam: "Chest X-ray PA", side: "none", sex: "F", age: 34, prior: false, aiDraft: false },
      text: `CLINICAL HISTORY: Cough for two weeks. ?infection.
TECHNIQUE: PA chest radiograph.
COMPARISON: None available.
FINDINGS: The lungs are clear. No consolidation, pleural effusion or pneumothorax. Heart size is normal. The mediastinum is not widened. No bony abnormality.
IMPRESSION: Normal chest radiograph.`,
      ai: "pneumothorax, -, 0.04\nconsolidation, -, 0.11\npleural effusion, -, 0.06",
    },
    "Wrong side in the conclusion (pneumothorax)": {
      ctx: { exam: "Chest X-ray AP", side: "none", sex: "M", age: 22, prior: false, aiDraft: false },
      text: `CLINICAL HISTORY: Sudden chest pain and breathlessness after a fall.
TECHNIQUE: AP chest radiograph.
COMPARISON: None available.
FINDINGS: There is a large left pneumothorax with the lung edge 4 cm from the chest wall. No mediastinal shift. The right lung is clear. No pleural effusion.
IMPRESSION: Large right pneumothorax.`,
      ai: "pneumothorax, left, 0.96\npleural effusion, -, 0.08",
    },
    "Conclusion says normal but findings show a bleed (CT head)": {
      ctx: { exam: "CT head", side: "none", sex: "F", age: 78, prior: false, aiDraft: false },
      text: `CLINICAL HISTORY: Fall at home, on anticoagulants, confused.
TECHNIQUE: Non-contrast CT head.
COMPARISON: None available.
FINDINGS: There is a thin acute subdural haematoma over the right cerebral convexity, measuring 6 mm in depth. No midline shift. The ventricles are normal in size. No skull fracture.
IMPRESSION: No acute intracranial abnormality.`,
      ai: "subdural haemorrhage, right, 0.88\nmidline shift, -, 0.05\nskull fracture, -, 0.09",
    },
    "Lung nodule: unit error and no follow-up advice": {
      ctx: { exam: "CT chest", side: "none", sex: "M", age: 61, prior: false, aiDraft: false },
      text: `CLINICAL HISTORY: Ex-smoker, chronic cough.
TECHNIQUE: CT chest with contrast.
COMPARISON: None available.
FINDINGS: There is a 7 mm solid nodule in the right upper lobe. The lungs are otherwise clear. No pleural effusion. No enlarged lymph nodes.
IMPRESSION: 7 cm right upper lobe nodule.`,
      ai: "lung nodule, right, 0.81",
    },
    "Wrong patient? Female anatomy in a male patient": {
      ctx: { exam: "CT abdomen and pelvis", side: "none", sex: "M", age: 55, prior: false, aiDraft: false },
      text: `CLINICAL HISTORY: Right-sided abdominal pain.
TECHNIQUE: CT abdomen and pelvis with contrast.
COMPARISON: None available.
FINDINGS: The liver, spleen, pancreas and kidneys are normal. No free intraperitoneal air. The bowel is normal in calibre. The uterus and ovaries are unremarkable. The abdominal aorta is aneurysmal, measuring 5.8 cm.
IMPRESSION: Abdominal aortic aneurysm 5.8 cm.`,
      ai: "abdominal aortic aneurysm, -, 0.97\nfree air, -, 0.03",
    },
    "AI-drafted report with a made-up comparison and personal data": {
      ctx: { exam: "Chest X-ray PA", side: "none", sex: "F", age: 47, prior: false, aiDraft: true },
      text: `CLINICAL HISTORY: Fever. Patient Asha Example, UHID: GH-2026-114552, mobile 98765 43210.
FINDINGS: Compared with the previous study, there is new consolidation in the left lower lobe. Possible small left pleural effusion. No pneumothorax.
IMPRESSION: Left lower lobe pneumonia. Small right pleural effusion. Mild cardiomegaly.`,
      ai: "consolidation, left, 0.91\npleural effusion, left, 0.52\ncardiomegaly, -, 0.18\npneumothorax, -, 0.62",
    },
  };
  const api = { REPORTS };
  global.RadSamples = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
