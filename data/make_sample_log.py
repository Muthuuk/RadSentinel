"""Make the MADE-UP access log used to demonstrate the Trust-Sentinel cyber agent.

Two weeks of normal use by 12 staff at an imaginary hospital, with three attacks hidden in it:
  1. password guessing from one address, ending in a successful log-in (account takeover)
  2. "impossible travel": one account logs in from the UK and the Netherlands 40 minutes apart
  3. a night-time bulk export of 1,800 records (possible data exfiltration)
Addresses come from the ranges reserved for documentation (RFC 5737), so none is real.
Run:  python data/make_sample_log.py   (writes data/sample_access_log.csv)
"""
import csv, random
from datetime import datetime, timedelta

random.seed(7)
staff = ["dr.patel", "dr.okafor", "dr.chen", "nurse.j.lee", "nurse.m.ali", "nurse.s.wood", "pharm.r.khan",
         "admin.k.brown", "admin.t.evans", "physio.a.roy", "dr.smith", "nurse.b.hughes"]
home_ip = {u: f"10.20.{i}.{10 + i}" for i, u in enumerate(staff)}
rows = []
start = datetime(2026, 11, 2)
for day in range(14):
    d = start + timedelta(days=day)
    if d.weekday() >= 5:
        continue
    for u in staff:
        t = d.replace(hour=random.randint(7, 9), minute=random.randint(0, 59))
        rows.append([t, u, home_ip[u], "UK", "login_ok", 0])
        for _ in range(random.randint(3, 6)):
            t += timedelta(minutes=random.randint(20, 90))
            rows.append([t, u, home_ip[u], "UK", "view", random.randint(3, 25)])
        if u.startswith("admin") and random.random() < 0.5:
            rows.append([t + timedelta(minutes=30), u, home_ip[u], "UK", "export", random.randint(10, 40)])
        if random.random() < 0.15:  # the odd mistyped password
            rows.append([t + timedelta(minutes=5), u, home_ip[u], "UK", "login_fail", 0])

# 1. password guessing, then success
atk = "203.0.113.45"
t = datetime(2026, 11, 10, 23, 41)
for i, u in enumerate(["nurse.j.lee", "dr.chen", "nurse.j.lee", "admin.t.evans", "nurse.j.lee", "nurse.j.lee", "dr.chen", "nurse.j.lee"]):
    rows.append([t + timedelta(seconds=40 * i), u, atk, "Unknown", "login_fail", 0])
rows.append([t + timedelta(minutes=7), "nurse.j.lee", atk, "Unknown", "login_ok", 0])
rows.append([t + timedelta(minutes=9), "nurse.j.lee", atk, "Unknown", "view", 240])
# 2. impossible travel
rows.append([datetime(2026, 11, 12, 9, 5), "dr.patel", home_ip["dr.patel"], "UK", "login_ok", 0])
rows.append([datetime(2026, 11, 12, 9, 45), "dr.patel", "198.51.100.23", "Netherlands", "login_ok", 0])
# 3. night-time bulk export
rows.append([datetime(2026, 11, 13, 2, 14), "admin.k.brown", "198.51.100.77", "UK", "login_ok", 0])
rows.append([datetime(2026, 11, 13, 2, 16), "admin.k.brown", "198.51.100.77", "UK", "export", 1800])

rows.sort(key=lambda r: r[0])
with open("data/sample_access_log.csv", "w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["time", "user", "ip", "country", "action", "records"])
    for r in rows:
        w.writerow([r[0].strftime("%Y-%m-%dT%H:%M:%SZ")] + r[1:])
print(len(rows), "rows written")
