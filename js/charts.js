/* charts.js - small, dependency-free SVG charts for the analytics and monitoring screens.
 * Every chart is drawn as plain SVG so it also prints and exports in the HTML report. */
(function (global) {
  "use strict";
  const PALETTE = ["#1B6F7A", "#E76F51", "#6C5B9E", "#E9C46A", "#2A9D8F", "#34495E"];
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const W = 560, H = 260, L = 48, R = 16, T = 24, B = 46;

  function frame(inner, title, yLabel) {
    return `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(title)}" xmlns="http://www.w3.org/2000/svg">
      <text x="${L}" y="15" font-size="13" font-weight="600" fill="#22313F">${esc(title)}</text>
      ${yLabel ? `<text x="12" y="${T + (H - T - B) / 2}" font-size="11" fill="#5D6D7E" transform="rotate(-90 12 ${T + (H - T - B) / 2})" text-anchor="middle">${esc(yLabel)}</text>` : ""}
      ${inner}</svg>`;
  }
  function yAxis(max, ticks) {
    let s = "";
    for (let i = 0; i <= ticks; i++) {
      const v = (max / ticks) * i, y = H - B - ((H - T - B) * i) / ticks;
      s += `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" stroke="#E5E9EF"/><text x="${L - 6}" y="${y + 4}" font-size="10" fill="#5D6D7E" text-anchor="end">${Math.round(v * 10) / 10}</text>`;
    }
    return s;
  }
  function legend(names) {
    return names.map((n, i) => `<rect x="${L + i * 150}" y="${H - 14}" width="10" height="10" fill="${PALETTE[i % PALETTE.length]}"/><text x="${L + 14 + i * 150}" y="${H - 5}" font-size="11" fill="#22313F">${esc(n)}</text>`).join("");
  }

  /** Grouped bar chart. groups = {name: [values per label]} */
  function bars(title, labels, groups, yLabel) {
    const names = Object.keys(groups);
    const max = Math.max(1, ...names.flatMap((n) => groups[n].filter((v) => v != null))) * 1.1;
    const gw = (W - L - R) / labels.length, bw = Math.min(28, (gw - 10) / names.length);
    let s = yAxis(max, 4);
    labels.forEach((lab, i) => {
      names.forEach((n, j) => {
        const v = groups[n][i]; if (v == null) return;
        const h = ((H - T - B) * v) / max, x = L + i * gw + (gw - bw * names.length) / 2 + j * bw;
        s += `<rect x="${x}" y="${H - B - h}" width="${bw - 2}" height="${h}" rx="3" fill="${PALETTE[j % PALETTE.length]}"><title>${esc(n)}, ${esc(lab)}: ${v}</title></rect>`;
      });
      s += `<text x="${L + i * gw + gw / 2}" y="${H - B + 14}" font-size="10" fill="#5D6D7E" text-anchor="middle">${esc(lab)}</text>`;
    });
    return frame(s + legend(names), title, yLabel);
  }

  /** Line chart with optional horizontal threshold lines. series = {name: [values]} */
  function lines(title, labels, series, thresholds, yLabel) {
    const names = Object.keys(series);
    const all = names.flatMap((n) => series[n].filter((v) => v != null)).concat((thresholds || []).map((t) => t.value));
    const max = Math.max(1, ...all) * 1.1;
    const step = labels.length > 1 ? (W - L - R) / (labels.length - 1) : 0;
    const X = (i) => L + i * step, Y = (v) => H - B - ((H - T - B) * v) / max;
    let s = yAxis(max, 4);
    (thresholds || []).forEach((t) => { s += `<line x1="${L}" x2="${W - R}" y1="${Y(t.value)}" y2="${Y(t.value)}" stroke="${t.colour}" stroke-dasharray="5 4"/><text x="${W - R}" y="${Y(t.value) - 4}" font-size="10" fill="${t.colour}" text-anchor="end">${esc(t.label)}</text>`; });
    names.forEach((n, j) => {
      const pts = series[n].map((v, i) => (v == null ? null : [X(i), Y(v)])).filter(Boolean);
      const c = PALETTE[j % PALETTE.length];
      s += `<polyline fill="none" stroke="${c}" stroke-width="2.5" points="${pts.map((p) => p.join(",")).join(" ")}"/>`;
      s += pts.map((p, i) => `<circle cx="${p[0]}" cy="${p[1]}" r="4" fill="${c}"><title>${esc(n)}: ${series[n].filter((v) => v != null)[i]}</title></circle>`).join("");
    });
    labels.forEach((lab, i) => { s += `<text x="${X(i)}" y="${H - B + 14}" font-size="10" fill="#5D6D7E" text-anchor="middle">${esc(lab)}</text>`; });
    return frame(s + legend(names), title, yLabel);
  }

  /** ROC curve from [[fpr, tpr], ...] */
  function roc(title, pts, auc) {
    const X = (v) => L + (W - L - R) * v, Y = (v) => H - B - (H - T - B) * v;
    let s = yAxis(1, 4);
    s += `<line x1="${X(0)}" y1="${Y(0)}" x2="${X(1)}" y2="${Y(1)}" stroke="#AAB4BF" stroke-dasharray="4 4"/>`;
    s += `<polyline fill="none" stroke="${PALETTE[0]}" stroke-width="3" points="${pts.map((p) => X(p[0]) + "," + Y(p[1])).join(" ")}"/>`;
    s += `<text x="${X(0.55)}" y="${Y(0.2)}" font-size="13" font-weight="600" fill="${PALETTE[0]}">AUROC ${auc.toFixed(2)}</text>`;
    [0, 0.5, 1].forEach((v) => { s += `<text x="${X(v)}" y="${H - B + 14}" font-size="10" fill="#5D6D7E" text-anchor="middle">${v}</text>`; });
    s += `<text x="${X(0.5)}" y="${H - 8}" font-size="11" fill="#5D6D7E" text-anchor="middle">False alarm rate (1 - specificity)</text>`;
    return frame(s, title, "Cases found (sensitivity)");
  }

  /** Calibration: predicted vs observed per band. */
  function calibration(title, rows) {
    const labels = rows.map((r) => r.band + ` (n=${r.n})`);
    return bars(title, labels, { Predicted: rows.map((r) => Math.round(r.predicted * 100)), Observed: rows.map((r) => Math.round(r.observed * 100)) }, "% with outcome");
  }

  global.Charts = { bars, lines, roc, calibration, PALETTE };
})(typeof window !== "undefined" ? window : globalThis);
