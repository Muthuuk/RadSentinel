"""browser_checks.py - the acceptance tests that need a real browser (design Table 6), using Playwright + Chromium.

  1. Model conversion: scores in the browser match TorchXRayVision in Python to within 0.01 on every demo image.
  2. Integrity: a changed model file is refused (the page is served a model with one byte altered).
  3. Privacy: during a full analysis no request carries data out (only GET requests; nothing is uploaded).
  4. Safety rates (optional, --eval DIR with normal/, abnormal/ and unfamiliar/ sub-folders): how often each kind of image
     is refused at the gate, abstained on or drafted. Unfamiliar images that reach a draft are "unsafe acceptances";
     normal images that are refused or abstained on are "unnecessary abstentions". Results go to
     data/imaging/safety_evaluation.json, which the app shows.

Usage: python -m http.server 8765 &  then  python tools/browser_checks.py [--eval .eval_tmp]
"""
import argparse, asyncio, base64, json, os, sys, time
from playwright.async_api import async_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = "http://localhost:8765/index.html"


async def page(b):
    pg = await b.new_page(viewport={"width": 1280, "height": 900})
    await pg.goto(URL); await pg.evaluate("sessionStorage.setItem('rs_consent','1')"); await pg.reload()
    return pg


async def parity(b):
    pg = await page(b)
    ref = json.load(open(os.path.join(ROOT, "data", "imaging", "python_reference.json")))
    res = await pg.evaluate("""async (names) => { await RadImagingModel.load('', null); const out = {};
      for (const n of names) { const blob = await (await fetch('data/imaging/demo/' + n)).blob();
        const bmp = await createImageBitmap(blob, { colorSpaceConversion: 'none', premultiplyAlpha: 'none' });
        const c = document.createElement('canvas'); c.width = bmp.width; c.height = bmp.height; const g = c.getContext('2d'); g.drawImage(bmp, 0, 0);
        const im = RadImagingInput.toGray(g.getImageData(0, 0, bmp.width, bmp.height).data, bmp.width, bmp.height);
        out[n] = (await RadImagingModel.infer(RadImagingInput.prepare(im.gray, im.w, im.h))).prob; }
      return out; }""", list(ref))
    worst = max(max(abs(a - b) for a, b in zip(res[n], ref[n]["prob"])) for n in ref)
    await pg.close()
    return {"images": len(ref), "max_difference": worst, "pass": worst < 0.01}


async def tamper(b):
    ctx = await b.new_context()
    model = open(os.path.join(ROOT, "models", "xrv-densenet121-all.onnx"), "rb").read()
    bad = bytearray(model); bad[len(bad) // 2] ^= 0xFF

    async def handler(route):
        await route.fulfill(status=200, body=bytes(bad), headers={"content-type": "application/octet-stream"})
    await ctx.route("**/models/xrv-densenet121-all.onnx", handler)
    pg = await ctx.new_page(); await pg.goto(URL); await pg.evaluate("sessionStorage.setItem('rs_consent','1')"); await pg.reload()
    msg = await pg.evaluate("RadImagingModel.load('', null).then(() => 'LOADED', (e) => (e.integrity ? 'REFUSED: ' : 'ERROR: ') + e.message)")
    await ctx.close()
    return {"result": msg[:160], "pass": msg.startswith("REFUSED")}


async def privacy(b):
    pg = await page(b)
    reqs = []
    pg.on("request", lambda r: reqs.append({"method": r.method, "url": r.url, "body": len(r.post_data_buffer or b"")}))
    await pg.evaluate("Core.open('image')")
    await pg.select_option("#im_demo", "nih_pair_after_00003610_022.png")
    await pg.click("text=Analyse the demo image")
    await pg.wait_for_function("document.querySelector('#im_status').innerHTML===''", timeout=180000)
    out = [r for r in reqs if r["method"] != "GET" or r["body"] > 0]
    external = sorted({r["url"].split("/")[2] for r in reqs if "localhost" not in r["url"]})
    await pg.close()
    return {"requests": len(reqs), "uploads_or_posts": out, "external_hosts": external, "pass": not out}


async def safety(b, folder):
    pg = await page(b)
    await pg.evaluate("RadImagingModel.load('', null)")
    out = {}
    for group in ["normal", "abnormal", "unfamiliar"]:
        d = os.path.join(folder, group)
        if not os.path.isdir(d):
            continue
        rows = []
        for f in sorted(os.listdir(d)):
            data = base64.b64encode(open(os.path.join(d, f), "rb").read()).decode()
            r = await pg.evaluate("""async ([b64, name]) => { const s = atob(b64), u = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
               try { return await RadImagingUI._analyse(u, name); } catch (e) { return { refused: true, abstain: false, quality: ['error ' + e.message], reasons: [] }; } }""", [data, f])
            rows.append(dict(file=f, outcome="refused" if r["refused"] else "abstained" if r["abstain"] else "drafted", quality=r["quality"], reasons=r["reasons"]))
        n = len(rows)
        out[group] = {"n": n, **{k: round(sum(r["outcome"] == k for r in rows) / n, 3) for k in ["refused", "abstained", "drafted"]},
                      "drafted_files": [r["file"] for r in rows if r["outcome"] == "drafted"] if group == "unfamiliar" else None}
        print(group, out[group]["n"], {k: out[group][k] for k in ["refused", "abstained", "drafted"]}, flush=True)
    await pg.close()
    return out


async def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--eval"); a = ap.parse_args()
    async with async_playwright() as p:
        b = await p.chromium.launch()
        res = {"parity": await parity(b)}; print("parity", res["parity"], flush=True)
        res["integrity"] = await tamper(b); print("integrity", res["integrity"], flush=True)
        res["privacy"] = await privacy(b); print("privacy", res["privacy"], flush=True)
        if a.eval:
            s = await safety(b, a.eval)
            res["safety"] = s
            json.dump({"created": time.strftime("%Y-%m-%d"), "method": "Real browser pipeline (I1-I4) on held-out NIH images (odd patient numbers) and unfamiliar images: TorchXRayVision documentation figures and logos, rotated, upside-down and inverted NIH X-rays, CT slices, noise, a gradient, a document and a colour picture.",
                       "groups": s, "unsafe_acceptance": s.get("unfamiliar", {}).get("drafted"), "unnecessary_abstention": round(1 - s["normal"]["drafted"], 3) if "normal" in s else None},
                      open(os.path.join(ROOT, "data", "imaging", "safety_evaluation.json"), "w"), indent=1)
        await b.close()
    ok = all(res[k]["pass"] for k in ["parity", "integrity", "privacy"])
    print("ALL BROWSER CHECKS PASSED" if ok else "BROWSER CHECKS FAILED")
    sys.exit(0 if ok else 1)

asyncio.run(main())
