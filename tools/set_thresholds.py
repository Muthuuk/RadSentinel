"""set_thresholds.py - sets the per-finding bands in data/imaging/thresholds.json from the scored NIH test set.

The test set is split by patient: patients with an EVEN NIH patient number form the calibration half (used here to set
thresholds); patients with an ODD number form the reporting half (used by the app to report accuracy). Setting thresholds
and reporting accuracy on the same images would make the results look better than they are.

Bands for each finding (scores are after the model's published operating points, so 0.5 is the operating point):
  likely          score >= the 95th percentile of the score among calibration images WITHOUT that finding
                  (about 95% specificity), and never below 0.55
  uncertain       0.5 <= score < likely
  not identified  score < 0.5   (written as "not identified by the AI", never as "no ...")
"""
import json, os
import numpy as np, pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
meta = json.load(open(os.path.join(ROOT, "models", "model_meta.json")))
L = meta["labels"]
d = pd.read_csv(os.path.join(ROOT, "data", "imaging", "nih_test_scores.csv"))
t = d[(d.in_test == 1) & (d.patient % 2 == 0)]
lab = t["labels"].str.split("|")
likely = {}
for k in L:
    y = lab.apply(lambda x: k in x)
    likely[k] = round(max(0.55, float(np.quantile(t[k][~y], 0.95))), 3)
out = {
    "version": "thr-1.0",
    "operating_point": 0.5,
    "likely": likely,
    "critical": ["Pneumothorax", "Mass", "Lung Lesion", "Fracture", "Enlarged Cardiomediastinum"],
    "abstain": {"critical_uncertain_count": 2, "novelty": "library p99 (data/imaging/reference/library.json)"},
    "refuse_novelty": 0.22,
    "orientation_margin": 0.02,
    "side_share": 0.65,
    "zone_share": 0.6,
    "calibration": f"NIH ChestX-ray14 subset, held-out test shard, {t.patient.nunique()} even-numbered patients ({len(t)} images)",
    "note": "Research thresholds for teaching. The uncertain band is wide because the model separates findings poorly on these images; that is reported, not hidden.",
}
json.dump(out, open(os.path.join(ROOT, "data", "imaging", "thresholds.json"), "w"), indent=1)
print(json.dumps(likely))
