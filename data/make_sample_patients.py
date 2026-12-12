"""Make the MADE-UP patient extract used by the Privacy by Design agent's re-identification check.

60 imaginary patients with age, sex, postcode district and diagnosis. Some combinations of age,
sex and postcode are unique, so the extract fails k-anonymity until ages are banded and postcodes
shortened. Run:  python data/make_sample_patients.py
"""
import csv, random
random.seed(11)
districts = ["LS17", "LS16", "LS6", "LS8", "HG1", "HG2", "BD9", "WF1"]
dx = ["Axial spondyloarthritis", "Crohn's disease", "Ulcerative colitis", "Rheumatoid arthritis", "Psoriatic arthritis"]
rows = []
for i in range(60):
    rows.append([f"P{i + 1:03d}", random.randint(19, 79), random.choice(["F", "M"]), random.choice(districts[:4]) if random.random() < 0.8 else random.choice(districts[4:]), random.choice(dx)])
with open("data/sample_patients.csv", "w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["id", "age", "sex", "postcode", "diagnosis"])
    w.writerows(rows)
print(len(rows), "rows written")
