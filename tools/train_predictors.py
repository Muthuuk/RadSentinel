"""
Trust-Sentinel - train the prevention and prediction models on open datasets.

Run:  python tools/train_predictors.py
Writes: data/predictors.json  (used by tile 12 "Predict & prevent" in the web app)
        data/model_metrics.json (results reported in the ABH 2027 paper)

Three open datasets (see data/open/ and the README for sources and licences):
 1. CISA Known Exploited Vulnerabilities (KEV) catalogue - vulnerabilities known to be exploited in the wild.
    Model: logistic regression predicting whether a KEV entry is linked to ransomware campaigns,
    so that patching can be prioritised (prevention).
 2. US HHS Office for Civil Rights breach portal (cases under investigation, July 2021 - August 2023).
    Model: logistic regression predicting whether a reported healthcare breach is large
    (10,000 or more people affected) from where the data was held and how it was breached.
 3. GenAI & Agentic AI Security Incidents (health-related subset): descriptive evidence only, because the
    dataset's own documentation says most of its severity and category labels come from rules, not review.

Logistic regression was chosen deliberately: it is explainable (each factor has a visible weight),
works on small tabular data, and can run inside a web browser with no server.
"""
import json, re, os
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.metrics import roc_auc_score, average_precision_score, brier_score_loss

ROOT = os.path.join(os.path.dirname(__file__), "..")
OPEN = os.path.join(ROOT, "data", "open")
SEED = 42


def top_k_precision(y, p, frac=0.1):
    """Share of true positives among the top `frac` highest-scored items (how useful the ranking is)."""
    n = max(1, int(len(p) * frac))
    idx = np.argsort(-p)[:n]
    return float(np.mean(np.asarray(y)[idx]))


def evaluate(X, y, name):
    """5-fold cross-validated scores for logistic regression and, for comparison, a random forest."""
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    lr = LogisticRegression(max_iter=2000, C=0.5, class_weight="balanced")
    rf = RandomForestClassifier(n_estimators=300, min_samples_leaf=3, class_weight="balanced", random_state=SEED)
    out = {"n": int(len(y)), "positives": int(y.sum()), "base_rate": round(float(y.mean()), 3)}
    for tag, m in (("logistic_regression", lr), ("random_forest", rf)):
        p = cross_val_predict(m, X, y, cv=cv, method="predict_proba")[:, 1]
        out[tag] = {"roc_auc": round(roc_auc_score(y, p), 3), "pr_auc": round(average_precision_score(y, p), 3),
                    "brier": round(brier_score_loss(y, p), 3), "precision_top10pct": round(top_k_precision(y, p), 3)}
        if tag == "logistic_regression":
            out["_oof"] = p
    print(name, {k: v for k, v in out.items() if k != "_oof"})
    return out


# ---------------------------------------------------------------- 1. CISA KEV
kev = pd.read_csv(os.path.join(OPEN, "cisa_kev.csv"))
kev["y"] = (kev["knownRansomwareCampaignUse"].str.strip().str.lower() == "known").astype(int)
kev["year"] = pd.to_datetime(kev["dateAdded"]).dt.year
text = (kev["vulnerabilityName"].fillna("") + " " + kev["shortDescription"].fillna("")).str.lower()
KEV_FLAGS = {
    "remote code execution": r"remote code execution|execute arbitrary code|code execution",
    "authentication bypass": r"authentication bypass|bypass authentication|improper authentication|missing authentication",
    "privilege escalation": r"privilege escalation|elevation of privilege|escalate privileges",
    "file transfer / backup software": r"file transfer|managed file|backup|moveit|goanywhere",
    "VPN, firewall or gateway": r"\bvpn\b|firewall|gateway|secure access|pulse connect|fortios|ssl vpn|netscaler|citrix adc",
    "deserialization": r"deseriali",
    "SQL injection": r"sql injection",
    "path traversal": r"path traversal|directory traversal",
    "memory corruption": r"use-after-free|buffer overflow|out-of-bounds|memory corruption|heap",
    "web browser": r"chrome|chromium|webkit|firefox|internet explorer|edge",
    "mobile device": r"\bios\b|android|iphone",
}
for k, rx in KEV_FLAGS.items():
    kev["f_" + k] = text.str.contains(rx, regex=True).astype(int)
top_vendors = kev["vendorProject"].value_counts().head(20).index.tolist()
for v in top_vendors:
    kev["v_" + v] = (kev["vendorProject"] == v).astype(int)
kev["recent_2024_on"] = (kev["year"] >= 2024).astype(int)
kev_cols = ["f_" + k for k in KEV_FLAGS] + ["v_" + v for v in top_vendors] + ["recent_2024_on"]
Xk, yk = kev[kev_cols].values, kev["y"].values
kev_metrics = evaluate(Xk, yk, "KEV ransomware")
# Temporal check: train on entries added before 2024, test on 2024 onwards (closer to real use).
tr, te = kev["year"] < 2024, kev["year"] >= 2024
lr_t = LogisticRegression(max_iter=2000, C=0.5, class_weight="balanced").fit(Xk[tr], yk[tr])
pt = lr_t.predict_proba(Xk[te])[:, 1]
kev_metrics["temporal_test_2024_on"] = {"n": int(te.sum()), "positives": int(yk[te].sum()),
                                         "roc_auc": round(roc_auc_score(yk[te], pt), 3), "pr_auc": round(average_precision_score(yk[te], pt), 3)}
print("KEV temporal", kev_metrics["temporal_test_2024_on"])
lr_k = LogisticRegression(max_iter=2000, C=0.5, class_weight="balanced").fit(Xk, yk)
kev["p"] = lr_k.predict_proba(Xk)[:, 1]
kev["p_oof"] = kev_metrics.pop("_oof")
kev_weights = sorted([{"factor": c.replace("f_", "").replace("v_", "vendor: ").replace("recent_2024_on", "added 2024 or later"),
                       "weight": round(float(w), 3)} for c, w in zip(kev_cols, lr_k.coef_[0])], key=lambda x: -abs(x["weight"]))

# ---------------------------------------------------------------- 2. HHS OCR breaches
hhs = pd.read_csv(os.path.join(OPEN, "hhs_breaches_2021_2023.csv"))
hhs["y"] = (hhs["individuals_affected"] >= 10000).astype(int)
LOC = ["Network Server", "Email", "Electronic Medical Record", "Paper/Films", "Laptop", "Desktop Computer", "Other Portable Electronic Device", "Other"]
TYPE = ["Hacking/IT Incident", "Unauthorized Access/Disclosure", "Theft", "Loss", "Improper Disposal"]
ENT = ["Healthcare Provider", "Health Plan", "Business Associate", "Healthcare Clearing House"]
for l in LOC:
    hhs["loc_" + l] = hhs["location_of_breached_information"].fillna("").str.contains(re.escape(l)).astype(int)
for t in TYPE:
    hhs["type_" + t] = hhs["type_of_breach"].fillna("").str.contains(re.escape(t)).astype(int)
for e in ENT[1:]:
    hhs["ent_" + e] = (hhs["covered_entity_type"] == e).astype(int)
hhs["ba_present"] = (hhs["business_associate_present"].str.strip().str.lower() == "yes").astype(int)
hhs_cols = ["loc_" + l for l in LOC] + ["type_" + t for t in TYPE] + ["ent_" + e for e in ENT[1:]] + ["ba_present"]
Xh, yh = hhs[hhs_cols].values, hhs["y"].values
hhs_metrics = evaluate(Xh, yh, "HHS large breach")
hhs_metrics.pop("_oof")
lr_h = LogisticRegression(max_iter=2000, C=0.5, class_weight="balanced").fit(Xh, yh)
hhs_weights = sorted([{"factor": c.split("_", 1)[1] if c != "ba_present" else "business associate involved",
                       "weight": round(float(w), 3)} for c, w in zip(hhs_cols, lr_h.coef_[0])], key=lambda x: -abs(x["weight"]))
hhs_desc = {
    "n": int(len(hhs)), "period": f'{pd.to_datetime(hhs["breach_submission_date"]).min():%d %b %Y} to {pd.to_datetime(hhs["breach_submission_date"]).max():%d %b %Y}',
    "people_affected_total": int(hhs["individuals_affected"].sum()),
    "share_hacking": round(float(hhs["type_Hacking/IT Incident"].mean()), 3),
    "people_share_hacking": round(float(hhs.loc[hhs["type_Hacking/IT Incident"] == 1, "individuals_affected"].sum() / hhs["individuals_affected"].sum()), 3),
    "by_type": hhs["type_of_breach"].value_counts().head(6).to_dict(),
    "by_location": {l: int(hhs["loc_" + l].sum()) for l in LOC},
    "large_share": round(float(yh.mean()), 3),
    "large_rate_by_location": {l: round(float(hhs.loc[hhs["loc_" + l] == 1, "y"].mean()), 3) for l in LOC if hhs["loc_" + l].sum() >= 10},
    "median_people": int(hhs["individuals_affected"].median()),
}
print("HHS desc", hhs_desc)

# ---------------------------------------------------------------- 3. GenAI incidents (health subset, descriptive)
gi = json.load(open(os.path.join(OPEN, "genai_incidents_health.json")))
inc = pd.DataFrame(gi["incidents"])
owasp = pd.Series([c for lst in inc["owasp_llm"] for c in (lst or [])]).value_counts().to_dict()
gi_desc = {"n": int(len(inc)), "total_in_source": gi["total_incidents_in_source"], "source": gi["source"],
           "by_attack_vector": inc["attack_vector"].value_counts().head(10).to_dict(),
           "by_severity": inc["severity"].value_counts().to_dict(),
           "by_category": inc["category"].value_counts().to_dict(),
           "by_year": {int(k): int(v) for k, v in inc["year"].value_counts().sort_index().items() if k >= 2018},
           "owasp_llm": owasp,
           "examples": inc[(inc["category"] == "real-world") & (inc["quality_tier"] != "auto")].sort_values("year", ascending=False)
           .head(25)[["title", "year", "attack_vector", "severity", "source"]].to_dict("records")}
print("GenAI health", {k: v for k, v in gi_desc.items() if k not in ("examples",)})

# ---------------------------------------------------------------- write outputs
pred = {
    "generated_by": "tools/train_predictors.py",
    "kev": {"intercept": round(float(lr_k.intercept_[0]), 4), "features": kev_cols, "coef": [round(float(c), 4) for c in lr_k.coef_[0]],
            "flags": KEV_FLAGS, "vendors": top_vendors, "weights": kev_weights[:14],
            "entries": kev.sort_values("dateAdded", ascending=False)[["cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "y", "p", "p_oof"]]
            .rename(columns={"cveID": "cve", "vendorProject": "vendor", "vulnerabilityName": "name", "dateAdded": "added", "y": "ransomware"})
            .assign(p=lambda d: d.p.round(3), p_oof=lambda d: d.p_oof.round(3)).to_dict("records")},
    "hhs": {"intercept": round(float(lr_h.intercept_[0]), 4), "features": hhs_cols, "coef": [round(float(c), 4) for c in lr_h.coef_[0]],
            "locations": LOC, "types": TYPE, "entities": ENT, "weights": hhs_weights[:12], "describe": hhs_desc},
    "incidents": gi_desc,
    "metrics": {"kev": kev_metrics, "hhs": hhs_metrics},
}
json.dump(pred, open(os.path.join(ROOT, "data", "predictors.json"), "w"), separators=(",", ":"))
json.dump({"kev": kev_metrics, "hhs": hhs_metrics, "hhs_describe": hhs_desc, "kev_weights": kev_weights[:10], "hhs_weights": hhs_weights[:10],
           "incidents": {k: v for k, v in gi_desc.items() if k != "examples"}}, open(os.path.join(ROOT, "data", "model_metrics.json"), "w"), indent=1)
print("wrote data/predictors.json", os.path.getsize(os.path.join(ROOT, "data", "predictors.json")) // 1024, "KB")
