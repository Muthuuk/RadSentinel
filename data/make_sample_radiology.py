"""Make the made-up radiology AI case file used by RadSentinel's accuracy monitor (tile R3).

1,200 chest X-ray cases over 12 months from three made-up hospitals. Each case has the AI's confidence score
for a critical finding (pneumothorax), the confirmed answer (truth: 1 = present) and the first radiologist's read.
Two problems are planted so the monitor has something to find:
  1. portable X-rays (bedside images, lower quality) - the AI finds fewer real cases;
  2. from October a scanner software update lowers the AI's scores for real cases (drift).
No real patients: every value is generated from a fixed random seed, so the file is the same every time.
Run: python data/make_sample_radiology.py
"""
import csv
import math
import random
from pathlib import Path

random.seed(2027)
SITES = [("Site A (teaching hospital)", 0.45), ("Site B (district hospital)", 0.35), ("Site C (rural health centre)", 0.20)]
SCANNERS = {"Site A (teaching hospital)": [("DR (digital)", 0.70), ("Portable DR", 0.30)],
            "Site B (district hospital)": [("DR (digital)", 0.50), ("CR (older)", 0.30), ("Portable DR", 0.20)],
            "Site C (rural health centre)": [("CR (older)", 0.80), ("Portable DR", 0.20)]}
AGES = [("18-39", 0.30), ("40-64", 0.40), ("65+", 0.30)]


def pick(options):
    r, acc = random.random(), 0.0
    for name, w in options:
        acc += w
        if r <= acc:
            return name
    return options[-1][0]


rows = []
for m in range(1, 13):
    month = f"2026-{m:02d}"
    for i in range(100):
        site = pick(SITES)
        scanner = pick(SCANNERS[site])
        sex = "F" if random.random() < 0.45 else "M"
        age = pick(AGES)
        truth = 1 if random.random() < 0.15 else 0
        if truth:
            mu = 2.2
            if scanner == "Portable DR":
                mu -= 1.9          # planted problem 1: bedside images hide small pneumothoraces
            if m >= 10:
                mu -= 1.6          # planted problem 2: drift after the October software update
        else:
            mu = -2.6 + (0.5 if scanner == "Portable DR" else 0.0)
        z = random.gauss(mu, 1.0) * 1.5   # spread of the scores
        score = 1 / (1 + math.exp(-z))
        rad = (1 if random.random() < 0.88 else 0) if truth else (1 if random.random() < 0.03 else 0)
        rows.append({"case_id": f"C{len(rows) + 1:05d}", "month": month, "site": site, "scanner": scanner, "sex": sex,
                     "age_band": age, "ai_score": f"{score:.3f}", "truth": truth, "radiologist": rad})

out = Path(__file__).with_name("sample_radiology_cases.csv")
with out.open("w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
print(f"wrote {len(rows)} cases to {out.name}")
