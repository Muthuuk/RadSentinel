"""make_ledger_variants.py - DICOM test variants for the v3.0 integrity experiment, and an independent Python version
of the canonical pixel form rs-px-1 (to check that JavaScript and Python give the same pixel fingerprint).

  python tools/make_ledger_variants.py variants   -> data/ledger/_runs/dicom_variants/*.dcm + manifest.json
  python tools/make_ledger_variants.py digest f1 f2 ...   -> prints JSON {file: {file, pixel}} using Python only

Each variant records what was changed and whether the change alters the image content ("pixelChange") or only the
file ("fileChange"), so detection and false-alarm rates can be counted without looking at the hashes.
Source: tests/fixtures/ledger/cxr_u16.dcm (made from the RSNA demo image: 512x512, 16-bit, rescale intercept -1024).
"""
import sys, os, json, hashlib, random, copy, io
import numpy as np
import pydicom
from pydicom.uid import ExplicitVRLittleEndian, ImplicitVRLittleEndian

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "tests/fixtures/ledger/cxr_u16.dcm")
OUT = os.path.join(ROOT, "data/ledger/_runs/dicom_variants")


def rspx(path):
    """rs-px-1 canonical pixel bytes, written independently of the JavaScript version."""
    with open(path, "rb") as f:
        head = f.read(132)
    if head[128:132] == b"DICM":
        d = pydicom.dcmread(path)
        photo = str(d.get("PhotometricInterpretation", "MONOCHROME2")).strip()
        if d.file_meta.TransferSyntaxUID.is_compressed:
            a = d.pixel_array
            rgb = np.stack([a] * 3, axis=-1).astype(np.uint8) if a.ndim == 2 else a.astype(np.uint8)
            h, w = rgb.shape[:2]
            return f"rs-px-1|rgb8|{w}|{h}|{photo}|u8\n".encode() + rgb.tobytes()
        raw = np.frombuffer(d.PixelData, dtype=("<i2" if d.PixelRepresentation == 1 else "<u2") if d.BitsAllocated == 16 else np.uint8)[: d.Rows * d.Columns]
        slope = float(d.get("RescaleSlope", 1) or 1); icpt = float(d.get("RescaleIntercept", 0) or 0)
        vals = raw.astype(np.float64) * slope + icpt
        if np.all(np.mod(vals, 1) == 0):
            body = vals.astype("<i4").tobytes(); enc = "i32le"
        else:
            body = vals.astype("<f8").tobytes(); enc = "f64le"
        return f"rs-px-1|dicom|{d.Columns}|{d.Rows}|{photo}|{enc}\n".encode() + body
    from PIL import Image
    im = Image.open(path)
    im = im.convert("RGB")
    return f"rs-px-1|rgb8|{im.width}|{im.height}|RGB|u8\n".encode() + im.tobytes()


def digests(path):
    with open(path, "rb") as f:
        b = f.read()
    try:
        px = hashlib.sha256(rspx(path)).hexdigest()
    except Exception as e:  # unreadable
        px = None
    return {"file": hashlib.sha256(b).hexdigest(), "pixel": px}


def variants():
    os.makedirs(OUT, exist_ok=True)
    rnd = random.Random(20261213)
    base = pydicom.dcmread(SRC)
    man = []

    def save(ds, name, kind, pixel_change, note, **kw):
        p = os.path.join(OUT, name)
        ds.save_as(p, enforce_file_format=True, **kw)
        man.append({"file": name, "kind": kind, "pixelChange": pixel_change, "note": note})

    for i in range(40):  # header rewrite: change or add descriptive tags only
        d = copy.deepcopy(base)
        tag = rnd.choice(["InstitutionName", "StudyDescription", "SeriesDescription", "OperatorsName", "StationName"])
        setattr(d, tag, "Rewritten %d %s" % (i, rnd.choice(["A", "B", "C"])))
        save(d, f"hdr_{i:02d}.dcm", "header rewrite", False, tag)
    d = copy.deepcopy(base); d.file_meta.TransferSyntaxUID = ImplicitVRLittleEndian
    save(d, "ts_implicit.dcm", "transfer syntax change", False, "explicit -> implicit VR little endian", implicit_vr=True, little_endian=True)
    for i in range(9):  # re-wrapping: identical data set with a different preamble
        d = copy.deepcopy(base); d.preamble = bytes(rnd.randrange(256) for _ in range(128))
        save(d, f"wrap_{i}.dcm", "re-wrap (preamble)", False, "random 128-byte preamble")
    for i in range(40):  # one stored pixel value changed by +1
        d = copy.deepcopy(base); a = d.pixel_array.copy(); y, x = rnd.randrange(a.shape[0]), rnd.randrange(a.shape[1]); a[y, x] = a[y, x] + 1
        d.PixelData = a.astype(np.uint16).tobytes(); save(d, f"px_{i:02d}.dcm", "pixel edit (+1)", True, f"({x},{y})")
    raw = open(SRC, "rb").read()
    poff = len(raw) - 512 * 512 * 2  # pixel data is the last element of the file
    for i in range(40):  # one bit flipped inside the pixel data bytes
        b = bytearray(raw); k = rnd.randrange(poff, len(raw)); b[k] ^= 1 << rnd.randrange(8)
        name = f"flip_px_{i:02d}.dcm"; open(os.path.join(OUT, name), "wb").write(bytes(b))
        man.append({"file": name, "kind": "bit flip in pixel data", "pixelChange": True, "note": f"byte {k}"})
    for i in range(20):  # one bit flipped in the header area (may make the file unreadable, or change a tag)
        b = bytearray(raw); k = rnd.randrange(132, poff - 12); b[k] ^= 1 << rnd.randrange(8)
        name = f"flip_hdr_{i:02d}.dcm"; open(os.path.join(OUT, name), "wb").write(bytes(b))
        man.append({"file": name, "kind": "bit flip in header", "pixelChange": None, "note": f"byte {k} (ground truth decided by decoding)"})
    for i in range(10):
        d = copy.deepcopy(base); d.RescaleIntercept = str(-1024 + rnd.choice([-3, -2, -1, 1, 2, 3]))
        save(d, f"rescale_{i}.dcm", "rescale intercept changed", True, d.RescaleIntercept)
    for i in range(10):
        d = copy.deepcopy(base); a = d.pixel_array[1 + i:, :].copy(); d.PixelData = a.astype(np.uint16).tobytes(); d.Rows = a.shape[0]
        save(d, f"crop_{i}.dcm", "crop", True, f"{1 + i} rows removed")
    for i in range(5):
        d = copy.deepcopy(base); d.PhotometricInterpretation = "MONOCHROME1"
        d.InstitutionName = "inv %d" % i
        save(d, f"photo_{i}.dcm", "photometric changed", True, "MONOCHROME2 -> MONOCHROME1")
    json.dump(man, open(os.path.join(OUT, "manifest.json"), "w"), indent=1)
    print(len(man), "DICOM variants")


if __name__ == "__main__":
    if sys.argv[1] == "variants":
        variants()
    elif sys.argv[1] == "digest":
        print(json.dumps({os.path.basename(p): digests(p) for p in sys.argv[2:]}))
