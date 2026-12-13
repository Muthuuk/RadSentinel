"""make_versions.py - writes data/imaging/versions.json and sbom.json.

versions.json lists the five separately versioned artefacts of the image AI (design section 5) with the SHA-256 of every
file. The app recomputes each hash when it loads and refuses to run if any file differs, so a tampered, corrupted or
silently changed model, threshold file, reference library or template is caught. Run this after any deliberate change,
bump that artefact's version below, and re-run all the tests before release (the old version stays in Git for rollback).

sbom.json is a small software bill of materials (CycloneDX 1.5): every outside component, its version and licence.
"""
import hashlib, json, os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARTEFACTS = {
    "model": ("mdl-1.0", [("models/xrv-densenet121-all.onnx", "image AI model (28 MB)"), ("models/model_meta.json", "model labels"), ("models/cam_weights.bin", "heat-map weights")]),
    "preparation": ("prep-1.0", [("js/imaging_input.js", "image preparation and quality gate")]),
    "thresholds": ("thr-1.0", [("data/imaging/thresholds.json", "bands and abstention rules"), ("data/imaging/pattern_rules.json", "pattern rules")]),
    "reference": ("ref-1.0", [("data/imaging/reference/library.json", "reference library"), ("data/imaging/reference/embeddings.bin", "reference fingerprints")]),
    "templates": ("tpl-1.0", [("data/imaging/report_templates.json", "report templates")]),
}


def sha(p):
    h = hashlib.sha256()
    with open(os.path.join(ROOT, p), "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    out = {"app": "RadSentinel", "image_ai": "2.0.0", "artefacts": {}}
    for k, (ver, files) in ARTEFACTS.items():
        out["artefacts"][k] = {"version": ver, "files": [{"path": p, "label": lab, "sha256": sha(p), "bytes": os.path.getsize(os.path.join(ROOT, p))} for p, lab in files]}
    json.dump(out, open(os.path.join(ROOT, "data", "imaging", "versions.json"), "w"), indent=1)
    meta = json.load(open(os.path.join(ROOT, "models", "model_meta.json")))
    comps = [
        {"type": "library", "name": "onnxruntime-web", "version": "1.31.1", "licenses": [{"license": {"id": "MIT"}}], "purl": "pkg:npm/onnxruntime-web@1.31.1",
         "description": "Runs the image AI in the browser (files in js/vendor/ort)"},
        {"type": "library", "name": "dicom-parser", "version": "1.8.21", "licenses": [{"license": {"id": "MIT"}}], "purl": "pkg:npm/dicom-parser@1.8.21",
         "description": "Reads DICOM headers and pixel data (js/vendor/dicom-parser)"},
        {"type": "machine-learning-model", "name": "TorchXRayVision densenet121-res224-all", "version": meta.get("xrv_version", ""),
         "licenses": [{"license": {"id": "Apache-2.0"}}], "description": "Code Apache-2.0. Weights trained on public collections, some with research-only terms: research and teaching use only.",
         "hashes": [{"alg": "SHA-256", "content": sha("models/xrv-densenet121-all.onnx")}], "externalReferences": [{"type": "website", "url": "https://github.com/mlmed/torchxrayvision"}]},
        {"type": "data", "name": "NIH ChestX-ray14 (subset)", "description": "Reference cases, test set and demo images. NIH Clinical Center: no restrictions on use; cite Wang et al. CVPR 2017.",
         "externalReferences": [{"type": "website", "url": "https://nihcc.app.box.com/v/ChestXray-NIHCC"}, {"type": "distribution", "url": "https://github.com/MichaelNoya/nih-chest-xray-webdataset-subset"}]},
        {"type": "data", "name": "COVID-19 image data collection (CC BY, CC BY-SA and Apache 2.0 images only)", "description": "Reference cases; each case keeps its own licence and source in library.json. Cohen et al. 2020.",
         "externalReferences": [{"type": "website", "url": "https://github.com/ieee8023/covid-chestxray-dataset"}]},
        {"type": "data", "name": "TorchXRayVision test images (PadChest JPEG, RSNA/NIH DICOM)", "description": "Demo images, from the TorchXRayVision repository tests folder. PadChest: CC BY-SA 4.0.",
         "externalReferences": [{"type": "website", "url": "https://github.com/mlmed/torchxrayvision/tree/master/tests"}]},
    ]
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "RadSentinel", "version": "2.0.0", "licenses": [{"license": {"id": "MIT"}}]}},
            "components": comps}
    json.dump(sbom, open(os.path.join(ROOT, "sbom.json"), "w"), indent=1)
    print("versions.json and sbom.json written")


if __name__ == "__main__":
    main()
