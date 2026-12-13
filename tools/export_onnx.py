"""export_onnx.py - builds the image AI files that RadSentinel v2.0 runs in the browser.

What it makes (all paths relative to the repository root):
  models/xrv-densenet121-all.onnx   the TorchXRayVision DenseNet-121 "all" model as ONNX, with four outputs:
                                      prob   1x18  scores after the model's published operating points (0.5 = operating point)
                                      raw    1x18  plain sigmoid scores (kept for transparency)
                                      embed  1x1024 the image "fingerprint" used for novelty and similar cases
                                      fmap   1x1024x7x7 feature map used to draw heat maps (class activation maps)
  models/cam_weights.bin            classifier weights (18x1024 float32) for the heat maps
  models/model_meta.json            labels, operating points and the preparation recipe
  data/imaging/reference/...        the reference library: fingerprints, scores, thumbnails, sources and licences,
                                      and the novelty threshold (99th percentile of leave-one-patient-out scores)
  data/imaging/nih_test_scores.csv  model scores on a labelled public test set (NIH ChestX-ray14 subset), no images
  data/imaging/python_reference.json  Python scores for the demo images, used to prove the browser gives the same answer

The image preparation below (prepare) is copied exactly in js/imaging_input.js, so Python and the browser feed the
model the same numbers: grey = mean of R, G, B; centre square crop; area-average resize to 224x224; scale 0..255 to
-1024..1024 (TorchXRayVision's convention).

Usage:
  python tools/export_onnx.py --ref-dir REF_IMAGES --ref-meta ref.csv --test-dir NIH_TEST --test-meta test.csv \
      --bbox BBox_List_2017.csv.gz   (the bbox list ships with TorchXRayVision)
The model weights are downloaded by TorchXRayVision on first use. Research and teaching use only: the weights were
trained on public collections, some of which are licensed for research only.
"""
import argparse, base64, hashlib, io, json, os
import numpy as np
from PIL import Image

PREP_VERSION = "prep-1.0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _axis_weights(n_in, n_out):
    """Area-average weights for one axis: output pixel i covers [i*s, (i+1)*s) of the input, s = n_in/n_out."""
    s = n_in / n_out
    W = np.zeros((n_out, n_in))
    for i in range(n_out):
        a, b = i * s, (i + 1) * s
        j0, j1 = int(np.floor(a)), min(int(np.ceil(b)), n_in)
        for j in range(j0, j1):
            W[i, j] = max(0.0, min(b, j + 1) - max(a, j))
        W[i] /= W[i].sum()
    return W


def prepare(rgb, size=224):
    """rgb: HxWx3 uint8 -> 1x1xSIZExSIZE float32 in TorchXRayVision's -1024..1024 range (same as the browser)."""
    g = rgb[..., :3].astype(np.float64).mean(axis=2)
    h, w = g.shape
    side = min(h, w)
    y0, x0 = (h - side) // 2, (w - side) // 2
    g = g[y0:y0 + side, x0:x0 + side]
    Wy, Wx = _axis_weights(side, size), _axis_weights(side, size)
    r = Wy @ g @ Wx.T
    return ((r / 255.0) * 2048.0 - 1024.0).astype(np.float32)[None, None]


def load_rgb(path):
    im = Image.open(path)
    if im.mode in ("I;16", "I;16B", "I"):
        a = np.asarray(im).astype(np.float64)
        a = (a - a.min()) / max(1.0, a.max() - a.min()) * 255.0
        im = Image.fromarray(a.astype(np.uint8))
    return np.asarray(im.convert("RGB"))


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def export_model():
    import torch, torchxrayvision as xrv
    torch.set_num_threads(2)
    m = xrv.models.DenseNet(weights="densenet121-res224-all").eval()
    op = m.op_threshs.clone()

    class Wrap(torch.nn.Module):
        def __init__(s):
            super().__init__(); s.m = m; s.register_buffer("op", op)

        def forward(s, x):
            f = torch.nn.functional.relu(s.m.features(x))
            e = torch.nn.functional.adaptive_avg_pool2d(f, 1).flatten(1)
            raw = torch.sigmoid(s.m.classifier(e))
            # TorchXRayVision's op_norm, written with torch.where so it exports cleanly: the operating point maps to 0.5
            prob = torch.where(raw < s.op, raw / (s.op * 2), 1.0 - (1.0 - raw) / ((1.0 - s.op) * 2))
            return prob, raw, e, f

    w = Wrap().eval()
    out = os.path.join(ROOT, "models", "xrv-densenet121-all.onnx")
    torch.onnx.export(w, torch.zeros(1, 1, 224, 224), out, input_names=["image"],
                      output_names=["prob", "raw", "embed", "fmap"], opset_version=17, dynamo=False)
    cw = m.classifier.weight.detach().numpy().astype(np.float32)
    cw.tofile(os.path.join(ROOT, "models", "cam_weights.bin"))
    meta = {"model": "TorchXRayVision densenet121-res224-all", "xrv_version": xrv.__version__,
            "labels": list(m.pathologies), "op_threshs": [round(float(x), 6) for x in op],
            "bias": [round(float(x), 6) for x in m.classifier.bias.detach()],
            "input": {"size": 224, "range": [-1024, 1024], "prep": PREP_VERSION},
            "licence": "Code Apache-2.0; weights for research and teaching only (trained on collections with research-only terms)",
            "source": "https://github.com/mlmed/torchxrayvision"}
    json.dump(meta, open(os.path.join(ROOT, "models", "model_meta.json"), "w"), indent=1)
    # check the exported model matches TorchXRayVision itself
    x = torch.randn(1, 1, 224, 224) * 400
    with torch.no_grad():
        ref = m(x).numpy()
    import onnxruntime as ort
    s = ort.InferenceSession(out)
    got = s.run(["prob"], {"image": x.numpy()})[0]
    print("ONNX vs TorchXRayVision max difference:", float(np.abs(ref - got).max()), "| MB", round(os.path.getsize(out) / 1e6, 1))
    return s


def run(sess, x):
    p, r, e, f = sess.run(None, {"image": x})
    return p[0], r[0], e[0], f[0]


def fp_dist(a, B):
    """Novelty distance used everywhere (same as js/retrieval.js): cosine distance between square-rooted fingerprints.
    The fingerprints are non-negative averages, and taking the square root first (a Hellinger-style distance) stops a few
    very large features from dominating. On our checks it separated chest X-rays from logos, diagrams, noise, rotated
    and inverted images clearly better than plain cosine distance (see the v2.0 delivery notes)."""
    a = np.sqrt(np.maximum(a, 0)); B = np.sqrt(np.maximum(B, 0))
    a = a / np.linalg.norm(a); B = B / np.linalg.norm(B, axis=1, keepdims=True)
    return 1.0 - B @ a


def build_reference(sess, ref_dir, meta_csv, k=5):
    """meta_csv columns: filename, patientid, finding, view, license, url, doi, collection."""
    import pandas as pd
    d = pd.read_csv(meta_csv).fillna("")
    rows, embs, probs = [], [], []
    for _, r in d.iterrows():
        p = os.path.join(ref_dir, r["filename"])
        if not os.path.exists(p):
            continue
        rgb = load_rgb(p)
        if min(rgb.shape[:2]) < 256:
            continue
        pr, _, e, _ = run(sess, prepare(rgb))
        embs.append(e); probs.append(pr)
        rows.append({"file": r["filename"], "patient": str(r["patientid"]), "finding": str(r["finding"]),
                     "view": str(r["view"]), "licence": str(r["license"]), "source": str(r["url"]), "doi": str(r["doi"]),
                     "collection": str(r["collection"]), "_rgb": rgb})
    E = np.array(embs, dtype=np.float32); P = np.array(probs, dtype=np.float32)
    # 1) remove exact or near-duplicate images, so a case can never be matched to a copy of itself
    keep = []
    for i in range(len(rows)):
        if not keep or fp_dist(E[i], E[keep]).min() > 0.002:
            keep.append(i)
    ndup = len(rows) - len(keep)
    rows = [rows[i] for i in keep]; E = E[keep]; P = P[keep]

    def loo_scores(E, rows):
        pats = np.array([r["patient"] for r in rows])
        return np.array([float(np.sort(fp_dist(E[i], E)[pats != rows[i]["patient"]])[:k].mean()) for i in range(len(rows))])
    # 2) quality control: drop cases far more unusual than the rest (usually journal figures with arrows or labels)
    loo = loo_scores(E, rows)
    qc = loo <= 3 * np.median(loo)
    nqc = int((~qc).sum())
    rows = [r for r, q in zip(rows, qc) if q]; E = E[qc]; P = P[qc]
    # 3) leave-one-patient-out novelty scores and the 99th-percentile threshold
    loo = loo_scores(E, rows)
    th99 = float(np.percentile(loo, 99))
    outd = os.path.join(ROOT, "data", "imaging", "reference")
    os.makedirs(os.path.join(outd, "thumbs"), exist_ok=True)
    for f in os.listdir(os.path.join(outd, "thumbs")):
        os.remove(os.path.join(outd, "thumbs", f))
    for i, r in enumerate(rows):
        im = Image.fromarray(r.pop("_rgb")).convert("L"); im.thumbnail((128, 128))
        r["id"] = f"ref{i:03d}"; r["thumb"] = f"thumbs/{r['id']}.jpg"
        im.save(os.path.join(outd, r["thumb"]), quality=80)
        r["scores"] = [round(float(x), 3) for x in P[i]]
        r["novelty_loo"] = round(float(loo[i]), 4)
    E.astype(np.float32).tofile(os.path.join(outd, "embeddings.bin"))
    lib = {"version": "ref-1.0", "k": k, "dim": int(E.shape[1]), "count": len(rows),
           "metric": "cosine distance between square-rooted fingerprints",
           "novelty_threshold_p99": round(th99, 4), "novelty_loo_median": round(float(np.median(loo)), 4),
           "novelty_loo_max": round(float(loo.max()), 4), "removed_duplicates": ndup, "removed_quality": nqc,
           "note": "Openly licensed frontal chest X-rays only: NIH ChestX-ray14 (no restrictions on use) and CC BY / CC BY-SA / Apache 2.0 images from the COVID-19 image data collection. Labels are the sources' own (NIH labels were mined from reports by text processing and contain errors). A demonstration library, not a hospital's governed case library.",
           "cases": rows}
    json.dump(lib, open(os.path.join(outd, "library.json"), "w"), separators=(",", ":"))
    print(f"reference: {len(rows)} cases ({ndup} duplicates and {nqc} quality outliers removed); "
          f"novelty threshold p99 {th99:.4f}, median {np.median(loo):.4f}")
    return E, rows, th99


def side_zone(cam):
    """Side and zone from a 7x7 heat map, exactly as js/imaging_model.js does it: take the hottest 10% of cells
    (the 5 hottest of 49), then the share of them on the image's left half (the middle column counts half) and the
    mean row. The image's left is the patient's right on a frontal X-ray."""
    flat = cam.flatten()
    idx = np.argsort(-flat, kind="stable")[:5]
    rows, cols = idx // 7, idx % 7
    left = float(np.sum(np.where(cols < 3, 1.0, np.where(cols == 3, 0.5, 0.0)))) / len(idx)
    zone_share = {z: float(np.mean([(0 if r_ < 7 / 3 else 1 if r_ < 14 / 3 else 2) == z for r_ in rows + 0.5])) for z in range(3)}
    zone = max(zone_share, key=zone_share.get)
    return {"heat_left_share": round(left, 3), "zone": int(zone), "zone_share": round(zone_share[zone], 3)}


def evaluate_test(sess, test_dir, test_meta_csv, bbox_csv=None):
    """Score a labelled public test set and save one row per image (no images), for the per-finding accuracy table.
    NIH labels: 14 findings. The other 4 model outputs are 'not measured'. The model was partly trained on NIH images,
    so these results are likely optimistic and are labelled 'research, not validated' in the app."""
    import pandas as pd
    d = pd.read_csv(test_meta_csv)
    meta = json.load(open(os.path.join(ROOT, "models", "model_meta.json")))
    labels = meta["labels"]
    cw = np.fromfile(os.path.join(ROOT, "models", "cam_weights.bin"), np.float32).reshape(len(labels), -1)
    boxes = {}
    if bbox_csv:
        b = pd.read_csv(bbox_csv)
        for _, r in b.iterrows():
            boxes.setdefault(r["Image Index"], []).append((r["Finding Label"], float(r.iloc[2]), float(r.iloc[3]), float(r.iloc[4]), float(r.iloc[5])))
    out, loc = [], []
    for _, r in d.iterrows():
        p = os.path.join(test_dir, r["Image Index"])
        if not os.path.exists(p):
            continue
        rgb = load_rgb(p)
        pr, _, e, f = run(sess, prepare(rgb))
        row = {"image": r["Image Index"], "patient": int(r["Patient ID"]), "sex": r["Patient Gender"],
               "age": int(r["Patient Age"]), "view": r["View Position"], "labels": r["Finding Labels"],
               # in_test = 1: part of the held-out test shard used for accuracy; 0: added only for the side (location) check
               "in_test": int(r.get("in_test", 1))}
        row.update({lab: round(float(x), 4) for lab, x in zip(labels, pr)})
        out.append(row)
        for (lab, x, y, w, h) in boxes.get(r["Image Index"], []):
            lab2 = {"Infiltrate": "Infiltration"}.get(lab, lab)
            if lab2 not in labels:
                continue
            cam = np.tensordot(cw[labels.index(lab2)], f, axes=1)  # 7x7 class activation map
            loc.append(dict(image=r["Image Index"], finding=lab2, box_centre_x=round((x + w / 2) / 1024.0, 3),
                            box_centre_y=round((y + h / 2) / 1024.0, 3), **side_zone(cam)))
    pd.DataFrame(out).to_csv(os.path.join(ROOT, "data", "imaging", "nih_test_scores.csv"), index=False)
    if loc:
        json.dump(loc, open(os.path.join(ROOT, "data", "imaging", "nih_test_localisation.json"), "w"), indent=0)
    print("test set scored:", len(out), "images;", len(loc), "boxes for side checks")


def python_reference(sess, demo_dir):
    out = {}
    for f in sorted(os.listdir(demo_dir)):
        if not f.lower().endswith((".png", ".jpg", ".jpeg")):
            continue
        x = prepare(load_rgb(os.path.join(demo_dir, f)))
        p, r, e, _ = run(sess, x)
        out[f] = {"prob": [round(float(v), 5) for v in p], "input_mean": round(float(x.mean()), 4),
                  "embed_norm": round(float(np.linalg.norm(e)), 4)}
    json.dump(out, open(os.path.join(ROOT, "data", "imaging", "python_reference.json"), "w"), indent=1)
    print("python reference written for", len(out), "demo images")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref-dir"); ap.add_argument("--ref-meta"); ap.add_argument("--demo-dir", default=os.path.join(ROOT, "data", "imaging", "demo"))
    ap.add_argument("--test-dir"); ap.add_argument("--test-meta"); ap.add_argument("--bbox", help="NIH BBox_List_2017.csv(.gz) for side checks")
    ap.add_argument("--skip-export", action="store_true", help="reuse models/xrv-densenet121-all.onnx instead of exporting again")
    a = ap.parse_args()
    if a.skip_export:
        import onnxruntime as ort
        s = ort.InferenceSession(os.path.join(ROOT, "models", "xrv-densenet121-all.onnx"))
    else:
        s = export_model()
    if a.ref_dir and a.ref_meta:
        build_reference(s, a.ref_dir, a.ref_meta)
    if a.test_dir and a.test_meta:
        evaluate_test(s, a.test_dir, a.test_meta, a.bbox)
    if os.path.isdir(a.demo_dir):
        python_reference(s, a.demo_dir)
