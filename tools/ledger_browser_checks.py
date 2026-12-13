"""ledger_browser_checks.py - v3.0 checks that need a real browser (Playwright + Chromium).

  1. End to end: analyse a demo image in tile I, sign the draft, then in tile B verify the image file, its pixels and the
     signed report text; withdraw consent and confirm a second sign-off is refused; erase and confirm verification stops.
  2. Tamper demonstration and full-chain verification in the page.
  3. Cross-implementation: the pixel fingerprint computed from Chromium's own decoder (canvas) for the saved check files,
     compared with Node (pngjs, jpeg-js, dicomParser) and Python (Pillow, pydicom).
  4. Privacy: no request during the whole flow carries data out (only GET requests).
  5. Timing: hashing, canonical pixels and the five ledger records for one study, in the browser.

Usage: python -m http.server 8765 &  then  python tools/ledger_browser_checks.py   (after tools/ledger_experiments.js e1)
Results are merged into data/ledger/experiment_results.json under "browser".
"""
import asyncio, json, os, subprocess
from playwright.async_api import async_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = "http://localhost:8765/index.html"
XC = os.path.join(ROOT, "data/ledger/_runs/xcheck")


async def main():
    out = {}
    async with async_playwright() as p:
        b = await p.chromium.launch()
        pg = await b.new_page(viewport={"width": 1280, "height": 900})
        reqs = []
        pg.on("request", lambda r: reqs.append({"method": r.method, "url": r.url, "body": len(r.post_data_buffer or b"")}))
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        await pg.goto(URL); await pg.evaluate("sessionStorage.setItem('rs_consent','1')"); await pg.reload()
        # 1. tile I with the demo image, then sign
        await pg.evaluate("Core.open('image')")
        await pg.select_option("#im_demo", "nih_00000001_000.png")
        t0 = await pg.evaluate("performance.now()")
        await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => /Analyse the demo/.test(x.textContent)).click()")
        await pg.wait_for_function("document.querySelector('#im_out') && /Provenance ledger/.test(document.querySelector('#im_out').innerText)", timeout=180000)
        card = await pg.evaluate("[...document.querySelectorAll('#im_out .card')].find(c => /Provenance ledger/.test(c.innerText)).innerText")
        out["tileI_card"] = card[:400]
        await pg.screenshot(path=os.path.join(ROOT, "data/ledger/_runs/tileI_ledger.png"), full_page=False)
        # confirm critical findings (mark each absent/present as the draft says) and sign
        await pg.fill("#sg_name", "Dr Test Reader")
        await pg.evaluate("""() => { document.querySelectorAll('input[type=radio][name^="cf_"]').forEach(r => { const g = document.querySelectorAll(`input[name="${r.name}"]`); if (![...g].some(x => x.checked)) { const want = /likely/.test(r.closest('tr') ? r.closest('tr').innerText : '') ? 'present' : 'absent'; const pick = [...g].find(x => x.value === want) || g[0]; pick.checked = true; } }); }""")
        await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => /Sign and record/.test(x.textContent)).click()")
        await pg.wait_for_timeout(2500)
        sg = await pg.evaluate("document.querySelector('#sg_out') ? document.querySelector('#sg_out').innerText : ''")
        out["signoff"] = sg[:500]
        report_text = await pg.evaluate("RadLedgerUI._state().cases.slice(-1)[0].reports.length ? RadLedgerUI._state().cases.slice(-1)[0].reports.slice(-1)[0].text : ''")
        # 2. tile B: verify image file, pixels (from a re-encoded copy) and the report text
        await pg.evaluate("Core.open('ledger')")
        await pg.wait_for_selector("#lg_file", timeout=20000)
        demo = os.path.join(ROOT, "data/imaging/demo/nih_00000001_000.png")
        await pg.set_input_files("#lg_file", demo); await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Verify file').click()")
        await pg.wait_for_timeout(1500); out["verify_original_png"] = (await pg.inner_text("#lg_vout"))[:300]
        await pg.set_input_files("#lg_file", os.path.join(XC, "nih_reencoded.png")); await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Verify file').click()")
        await pg.wait_for_timeout(1500); out["verify_reencoded_png"] = (await pg.inner_text("#lg_vout"))[:300]
        await pg.set_input_files("#lg_file", os.path.join(XC, "nih_q95.jpg")); await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Verify file').click()")
        await pg.wait_for_timeout(1500); out["verify_jpeg_copy"] = (await pg.inner_text("#lg_vout"))[:300]
        if report_text:
            await pg.fill("#lg_text", report_text.replace("\n", "\r\n") + "  ")
            await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Verify report text').click()")
            await pg.wait_for_timeout(800); out["verify_report_text"] = (await pg.inner_text("#lg_vout"))[:300]
            await pg.fill("#lg_text", report_text.replace("FINDINGS", "FINDINGZ"))
            await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Verify report text').click()")
            await pg.wait_for_timeout(800); out["verify_edited_report_text"] = (await pg.inner_text("#lg_vout"))[:300]
        await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Verify the whole chain').click()")
        await pg.wait_for_timeout(800); out["verify_chain"] = (await pg.inner_text("#lg_cout"))[:300]
        await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => /tampering/.test(x.textContent)).click()")
        await pg.wait_for_timeout(800); out["tamper_demo"] = (await pg.inner_text("#lg_cout"))[:400]
        await pg.screenshot(path=os.path.join(ROOT, "data/ledger/_runs/tileB.png"), full_page=True)
        # withdraw consent, then sign again in tile I: refused
        await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Withdraw consent').click()")
        await pg.wait_for_timeout(1200); out["withdraw"] = (await pg.inner_text("#lg_msg"))[:300]
        await pg.evaluate("Core.open('image')"); await pg.wait_for_timeout(800)
        out["second_signoff_after_withdrawal"] = await pg.evaluate("""async () => { const st = RadLedgerUI._state(), k = st.cases.slice(-1)[0];
            const r = await RadLedgerUI.onSigned(k.c, { name: 'Dr Test Reader', text: k.reports[0].text + '\\nADDENDUM: none.', reject: false }, k.reports[0].fhir); return r; }""")
        # erase, then verification of the original file must stop
        await pg.evaluate("Core.open('ledger')"); await pg.wait_for_selector("#lg_file")
        await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Erase this study').click()")
        await pg.wait_for_timeout(1200); out["erase"] = (await pg.inner_text("#lg_msg"))[:300]
        await pg.set_input_files("#lg_file", demo); await pg.evaluate("[...document.querySelectorAll('#panel button')].find(x => x.textContent === 'Verify file').click()")
        await pg.wait_for_timeout(1500); out["verify_after_erasure"] = (await pg.inner_text("#lg_vout"))[:300]
        # 3. Chromium's pixel fingerprints for the cross-implementation files
        names = sorted(f for f in os.listdir(XC) if not f.endswith(".json"))
        chrome = {}
        for n in names:
            data = open(os.path.join(XC, n), "rb").read()
            chrome[n] = await pg.evaluate("""async ([b64, name]) => { const bytes = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
                const px = await RadImagingUI._canonPixels(bytes, name); return RadProvenance.sha256Hex(px); }""", [__import__("base64").b64encode(data).decode(), n])
        js = json.load(open(os.path.join(XC, "js_digests.json")))
        py = json.loads(subprocess.check_output(["python3", os.path.join(ROOT, "tools/make_ledger_variants.py"), "digest"] + [os.path.join(XC, n) for n in names]))
        out["crossImplementation"] = [{"file": n, "chromium_eq_node": chrome[n] == js[n]["pixel"], "chromium_eq_python": chrome[n] == py[n]["pixel"], "node_eq_python": js[n]["pixel"] == py[n]["pixel"]} for n in names]
        # 5. timing of one study's ledger work in the browser (no model): consent, access, image, analysis, report
        out["timing_ms"] = await pg.evaluate("""async () => { const PV = RadProvenance, st = await RadLedgerUI.ensure(), L = st.L;
            const bytes = new Uint8Array(await (await fetch('data/imaging/demo/nih_00000001_000.png')).arrayBuffer());
            const t = []; let a = performance.now(); const fd = await PV.sha256Hex(bytes); t.push(['file SHA-256', performance.now() - a]);
            a = performance.now(); const px = await RadImagingUI._canonPixels(bytes, 'x.png'); await PV.sha256Hex(px); t.push(['decode + canonical pixels + SHA-256', performance.now() - a]);
            const tok = PV.newToken(); a = performance.now();
            await L.consent('HA', tok, { purpose: 'care', recipients: ['HA'] }); await L.access('HA', tok, 'care', 'image');
            const im = await L.anchorImage('HA', tok, { fileBytes: bytes, pixelBytes: px }); const an = await L.anchorAnalysis('HA', tok, im.id, { decision: 'drafted' }, st.arts.byKind);
            const rad = await L.newRadiologist('HA', 'rad_timing'); a = performance.now();
            await L.consent('HA', tok, { purpose: 'teaching', recipients: ['HA'] });
            const b0 = performance.now(); const rp = await L.anchorReport('HA', tok, im.id, an.id, 'FINDINGS: x', { resourceType: 'DiagnosticReport' }, rad.certId); t.push(['one REPORT block (3 nodes, sign + endorse + check)', performance.now() - b0]);
            a = performance.now(); await L.verifyItem(rp.id, 'content', await PV.sha256Hex(PV.canonReportText('FINDINGS: x'))); t.push(['verify one item (receipt + 2-of-3 endorsements)', performance.now() - a]);
            return t.map(([k, v]) => [k, +v.toFixed(1)]); }""")
        out["requests"] = {"total": len(reqs), "nonGET": [r for r in reqs if r["method"] != "GET"], "withBody": [r for r in reqs if r["body"]]}
        out["pageErrors"] = errors
        await b.close()
    res_path = os.path.join(ROOT, "data/ledger/experiment_results.json")
    R = json.load(open(res_path)); R["browser"] = out; json.dump(R, open(res_path, "w"), indent=1)
    print(json.dumps(out, indent=1)[:6000])


asyncio.run(main())
