"""
Trust-Sentinel - build the AI Incident Database (AIID) lookup used by tile 12.

The AIID (incidentdatabase.ai) is a public record of real-world AI failures and harms, a little like the
CVE list for software flaws. It publishes a full snapshot of the database every week. This script turns
that snapshot into a small file, data/open/aiid_incidents.json, so the app can look up any AI tool or
organisation (for example ChatGPT, Copilot, Gemini, Tesla) inside the user's browser.

Only facts and links are kept: incident number, date, title, the organisations alleged to have deployed,
developed or been harmed by the AI, the MIT risk domain, and the link to the incident page. The AIID's own
report texts are not copied. Unless otherwise noted, the AIID is shared under CC BY-SA 4.0; please cite
McGregor (2021) and link to each incident.

Usage:
  python tools/build_aiid_index.py              # download the latest weekly snapshot (used by the GitHub Action)
  python tools/build_aiid_index.py --from-genai path/to/aiid_full.json
                                                # build from the open GenAI-incidents copy of the AIID snapshot
"""
import argparse, ast, csv, io, json, os, re, sys, tarfile, urllib.request
from datetime import date

ROOT = os.path.join(os.path.dirname(__file__), "..")
OUT = os.path.join(ROOT, "data", "open", "aiid_incidents.json")
INDEX = "https://incidentdatabase.ai/research/snapshots/"
R2 = "https://pub-72b2b2fc36ec423189843747af98f80e.r2.dev"
HEALTH = re.compile(r"\b(health\w*|hospital\w*|patient\w*|clinic\w*|medic\w*|nhs|diagnos\w*|doctor\w*|nurs\w*|pharma\w*|therap\w*|mental|cancer|surg\w*|drug\w*|insur\w*)\b", re.I)


FIX = {"Ai": "AI", "Openai": "OpenAI", "Llm": "LLM", "Chatgpt": "ChatGPT", "Xai": "xAI", "Deepmind": "DeepMind", "Github": "GitHub", "Youtube": "YouTube", "Tiktok": "TikTok", "Linkedin": "LinkedIn", "Nhs": "NHS", "Ibm": "IBM"}
MIT = {"1": "Discrimination and toxicity", "2": "Privacy and security", "3": "Misinformation", "4": "Malicious actors and misuse",
       "5": "Human-computer interaction", "6": "Socioeconomic and environmental harms", "7": "AI system safety, failures and limitations"}


def pretty(slug):
    return " ".join(FIX.get(w.capitalize(), w.capitalize()) for w in re.split(r"[-_ ]", slug) if w)


def as_list(raw):
    """The snapshot stores lists of organisations as JSON or Python-style text."""
    if not raw:
        return []
    for parse in (json.loads, ast.literal_eval):
        try:
            v = parse(raw)
            return [str(x) for x in v] if isinstance(v, list) else []
        except Exception:
            pass
    return []


# An identifying User-Agent pointing to this project. The snapshot host refuses Python's default one (HTTP 403).
UA = "Trust-Sentinel/1.2 (+https://github.com/Muthuuk/Trust-Sentinel; weekly AIID snapshot refresh)"


def get(url, timeout):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=timeout).read()


def from_snapshot():
    html = get(INDEX, 60).decode("utf-8", "replace")
    stamps = sorted(set(re.findall(r"backup-(\d{14})\.tar\.bz2", html)))
    if not stamps:
        sys.exit("No snapshot links found on the AIID snapshots page; the page may have changed.")
    name = f"backup-{stamps[-1]}.tar.bz2"
    print("Downloading", name)
    blob = get(f"{R2}/{name}", 600)
    want = {"incidents.csv", "classifications_MIT.csv", "duplicates.csv"}
    files = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:bz2") as tf:
        for m in tf.getmembers():
            base = m.name.split("/")[-1]
            if base in want and "mongodump_full_snapshot" in m.name:
                files[base] = list(csv.DictReader(io.StringIO(tf.extractfile(m).read().decode("utf-8", "replace"))))
    if "incidents.csv" not in files:
        sys.exit("incidents.csv not found in the snapshot; the archive layout may have changed.")
    mit = {}
    for r in files.get("classifications_MIT.csv", []):
        try:
            mit[int(r["Incident ID"])] = (r.get("Risk Domain") or "").strip()
        except (KeyError, ValueError):
            pass
    dups = set()
    for r in files.get("duplicates.csv", []):
        try:
            dups.add(int(r["duplicate_incident_number"]))
        except (KeyError, ValueError):
            pass
    out = []
    for r in files["incidents.csv"]:
        try:
            iid = int(r["incident_id"])
        except (KeyError, ValueError):
            continue
        if iid in dups or not (r.get("title") or "").strip():
            continue
        dep, dev = as_list(r.get("Alleged deployer of AI system")), as_list(r.get("Alleged developer of AI system"))
        harmed = as_list(r.get("Alleged harmed or nearly harmed parties"))
        out.append(row(iid, r.get("date", ""), r["title"].strip(), dep + dev, harmed, mit.get(iid, ""), (r.get("description") or "")))
    return out, f"AIID weekly snapshot {name}"


def from_genai(path):
    d = json.load(open(path))
    prov = json.load(open(path.replace(".json", ".provenance.json"))) if os.path.exists(path.replace(".json", ".provenance.json")) else {}
    out = []
    for x in d:
        dom = next((t.split(":", 1)[1] for t in x.get("tags", []) if t.startswith("mit-risk-domain:")), "")
        dom = MIT.get(dom[:1], "") if dom else ""
        orgs = [o.strip() for o in (x.get("affected") or "").split(",") if o.strip() and o.strip().lower() != "unknown"]
        out.append(row(x["aiid_id"], x.get("date", ""), x["title"], orgs, [], dom, ""))
    return out, f"AIID weekly snapshot {prov.get('snapshot_filename', '')} via the open GenAI & Agentic AI Security Incidents dataset (security-relevant subset)"


def row(iid, d, title, orgs, harmed, domain, desc):
    orgs = sorted(set(pretty(o) for o in orgs))
    domain = MIT.get(domain.strip()[:1], domain) if domain[:1].isdigit() else domain
    return {"id": iid, "date": (d or "")[:10], "title": title, "orgs": orgs, "harmed": [pretty(h) for h in harmed][:6],
            "domain": domain, "health": bool(HEALTH.search(title + " " + desc + " " + " ".join(harmed)))}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-genai")
    a = ap.parse_args()
    rows, source = from_genai(a.from_genai) if a.from_genai else from_snapshot()
    rows.sort(key=lambda r: -r["id"])
    meta = {"source": source, "built": str(date.today()), "count": len(rows),
            "licence": "AI Incident Database, CC BY-SA 4.0 unless otherwise noted; cite McGregor (2021) and each incident at https://incidentdatabase.ai/cite/<id>",
            "incidents": rows}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump(meta, open(OUT, "w"), separators=(",", ":"))
    print(f"wrote {OUT}: {len(rows)} incidents, {sum(r['health'] for r in rows)} health-related, {os.path.getsize(OUT)//1024} KB")
