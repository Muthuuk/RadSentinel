/* core.js - shared user-interface engine for the ABH 2027 agent apps.
 *
 * It provides:
 *   - the 3D module tiles and the panel each tile opens
 *   - the "agent trace" panel, which shows every plan / act / check step the agent takes
 *   - a report collector that turns results into a printable HTML report
 *   - a guided tour engine (evaluators asked for a guided walk-through of the full app)
 *   - a simple return-on-investment (ROI) calculator shared by all three apps
 *
 * Nothing here sends data anywhere: everything runs inside the browser.
 */
(function (global) {
  "use strict";

  const $ = (sel, root) => (root || document).querySelector(sel);
  const h = (tag, attrs, ...kids) => {
    const el = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => {
      if (k === "class") el.className = v;
      else if (k === "html") el.innerHTML = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v);
    });
    kids.flat().forEach((k) => el.append(k instanceof Node ? k : document.createTextNode(String(k))));
    return el;
  };
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const Core = {
    modules: {},
    current: null,
    reportItems: [],

    /** Build the tiles and wire them to their render functions. */
    init(opts) {
      this.opts = opts;
      const tiles = $("#tiles");
      opts.modules.forEach((m) => {
        this.modules[m.id] = m;
        const t = h("button", { class: "tile", type: "button", "data-id": m.id, style: `--b:${m.color || "var(--brand)"}`,
          "aria-label": m.label, onclick: () => this.open(m.id) },
          h("span", { class: "ico", "aria-hidden": "true" }, m.icon), h("strong", {}, m.label), h("small", {}, m.desc));
        tiles.append(t);
      });
      $("#btnTour") && $("#btnTour").addEventListener("click", () => this.startTour(opts.tour || []));
      $("#btnReport") && $("#btnReport").addEventListener("click", () => this.exportReport());
      $("#btnClear") && $("#btnClear").addEventListener("click", () => { this.clearTrace(); this.reportItems = []; });
      const cfg = global.APP_CONFIG || {};
      $("#btnFeedback") && $("#btnFeedback").addEventListener("click", () => {
        // Open the in-app feedback tile when the app has one; otherwise the form in a new tab.
        if (window.Core.modules.feedback) window.Core.open("feedback");
        else if (cfg.msFormsUrl && !cfg.msFormsUrl.includes("PASTE")) window.open(cfg.msFormsUrl, "_blank", "noopener");
        else window.location.href = "feedback.html";
      });
      this.open(opts.modules[0].id);
    },

    open(id) {
      document.querySelectorAll(".tile").forEach((t) => t.classList.toggle("active", t.dataset.id === id));
      const panel = $("#panel");
      panel.innerHTML = "";
      this.current = id;
      this.modules[id].render(panel);
      this.trace("Plan", `Opened the "${this.modules[id].label}" tool.`);
      return panel;
    },

    /** Add a step to the agent trace. kind: "" | "check" | "alert" */
    trace(step, text, kind) {
      const li = h("li", { class: kind || "" }, h("b", {}, step), text);
      const list = $("#trace");
      if (!list) return;
      list.prepend(li);
    },
    clearTrace() { const l = $("#trace"); if (l) l.innerHTML = ""; },

    /** Remember a result for the exported report. */
    addReport(title, html) {
      this.reportItems = this.reportItems.filter((r) => r.title !== title);
      this.reportItems.push({ title, html, time: new Date().toLocaleString("en-GB") });
    },

    exportReport() {
      const cfg = global.APP_CONFIG || {};
      if (!this.reportItems.length) { alertBox("Run at least one tool first, then export the report."); return; }
      const body = this.reportItems.map((r) => `<h2>${esc(r.title)}</h2><p style="color:#666">${esc(r.time)}</p>${r.html}`).join("<hr>");
      const doc = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${esc(cfg.appName)} report</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:860px;margin:30px auto;color:#22313F;line-height:1.5}
h1{color:${cfg.brand || "#1F3A5F"}}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px}
.note{background:#FFF4E5;padding:10px;border-left:5px solid #B9770E}</style></head><body>
<h1>${esc(cfg.appName)} - summary report</h1>
<p class="note">${esc(cfg.disclaimer)}</p>${body}
<p style="margin-top:30px;color:#666">Clinician name and signature: ______________________ &nbsp; Date: __________</p></body></html>`;
      const blob = new Blob([doc], { type: "text/html" });
      const a = h("a", { href: URL.createObjectURL(blob), download: `${cfg.appName}_report.html` });
      document.body.append(a); a.click(); a.remove();
      this.trace("Act", "Report exported as an HTML file (open it and print to PDF if needed).", "check");
    },

    /* ---------------- guided tour ---------------- */
    startTour(steps) {
      if (!steps.length) return;
      let i = 0;
      const box = $("#tour");
      const show = () => {
        const s = steps[i];
        if (s.module) this.open(s.module);
        if (s.action) setTimeout(() => s.action(), 60);
        box.innerHTML = "";
        box.append(
          h("div", { class: "count" }, `Guided tour - step ${i + 1} of ${steps.length}`),
          h("h4", {}, s.title),
          h("p", {}, s.text),
          h("div", { class: "row" },
            h("button", { class: "btn3d small light", type: "button", onclick: () => { if (i > 0) { i--; show(); } } }, "Back"),
            i < steps.length - 1
              ? h("button", { class: "btn3d small", type: "button", onclick: () => { i++; show(); } }, "Next")
              : h("button", { class: "btn3d small gold", type: "button", onclick: () => { box.classList.add("hidden"); if (window.Core.modules.feedback) window.Core.open("feedback"); else window.location.href = "feedback.html"; } }, "Finish and give feedback"),
            h("button", { class: "btn3d small danger", type: "button", onclick: () => box.classList.add("hidden") }, "Close"))
        );
        box.classList.remove("hidden");
      };
      this.trace("Plan", "Guided tour started: the agent will run example cases through every tool.");
      show();
    },

    /* ---------------- explanation bars ---------------- */
    bars(items) {
      const max = Math.max(0.5, ...items.map((x) => Math.abs(x.value)));
      const wrap = h("div", { class: "bars" });
      items.forEach((x) => {
        const pct = Math.min(50, (Math.abs(x.value) / max) * 50);
        const fill = h("div", { class: "fill " + (x.value >= 0 ? "pos" : "neg"), style: `width:${pct}%` });
        wrap.append(h("div", { class: "bar" }, h("span", {}, x.label), h("div", { class: "track" }, fill, h("div", { class: "mid" })),
          h("span", {}, (x.value >= 0 ? "+" : "") + x.value.toFixed(2))));
      });
      return wrap;
    },

    /* ---------------- ROI calculator ---------------- */
    roi(container, d) {
      container.append(h("div", { class: "card" },
        h("h2", {}, "Return on investment (ROI) calculator"),
        h("p", { class: "hint" }, d.intro),
        (() => {
          const g = h("div", { class: "grid2" });
          d.fields.forEach((f) => g.append(h("div", {}, h("label", { for: "roi_" + f.id }, f.label),
            h("input", { type: "number", id: "roi_" + f.id, value: f.value, step: "any", min: "0" }))));
          return g;
        })(),
        h("div", { class: "row" }, h("button", { class: "btn3d", type: "button", id: "roiRun" }, "Calculate ROI")),
        h("div", { id: "roiOut" })));
      $("#roiRun").addEventListener("click", () => {
        const v = {};
        d.fields.forEach((f) => (v[f.id] = parseFloat($("#roi_" + f.id).value) || 0));
        const r = d.compute(v);
        const fmt = (n) => (n < 0 ? "-£" : "£") + Math.abs(Math.round(n)).toLocaleString("en-GB");
        const rows = r.years.map((y) => `<tr><td>${y.label}</td><td>${fmt(y.cost)}</td><td>${fmt(y.benefit)}</td><td>${fmt(y.cumulative)}</td></tr>`).join("");
        const html = `<table class="data"><tr><th>Year</th><th>Cost</th><th>Benefit</th><th>Cumulative net</th></tr>${rows}</table>
          <p><b>Three-year ROI:</b> ${r.roi.toFixed(0)}% &nbsp; <b>Payback:</b> ${r.payback}</p>
          <p class="hint">${d.note}</p>`;
        $("#roiOut").innerHTML = `<div class="result green">${html}</div>`;
        this.trace("Act", `ROI calculated: ${r.roi.toFixed(0)}% over three years; payback ${r.payback}.`, "check");
        this.addReport("Return on investment", html);
      });
    },
  };

  /** Shared ROI maths: set-up cost in year 0, then running cost and benefit with an adoption ramp. */
  Core.roiModel = function (setup, running, benefit, ramp) {
    ramp = ramp || [0.6, 1, 1];
    const years = [{ label: "Year 0 (set-up)", cost: setup, benefit: 0 }];
    ramp.forEach((r, i) => years.push({ label: `Year ${i + 1}`, cost: running, benefit: benefit * r }));
    let cum = 0, payback = "not within 3 years";
    years.forEach((y, i) => {
      const before = cum;
      cum += y.benefit - y.cost; y.cumulative = cum;
      if (payback.startsWith("not") && before < 0 && cum >= 0 && i > 0) {
        const months = 12 * (i - 1) + Math.ceil(12 * (-before) / (y.benefit - y.cost));
        payback = `about ${months} months after go-live`;
      }
    });
    const tc = years.reduce((a, y) => a + y.cost, 0), tb = years.reduce((a, y) => a + y.benefit, 0);
    return { years, roi: ((tb - tc) / tc) * 100, payback };
  };

  function alertBox(msg) {
    const p = $("#panel");
    const n = h("div", { class: "result amber", role: "status" }, msg);
    p.prepend(n); setTimeout(() => n.remove(), 4000);
  }

  Core.h = h; Core.$ = $; Core.esc = esc; Core.alertBox = alertBox;
  global.Core = Core;
})(typeof window !== "undefined" ? window : globalThis);
