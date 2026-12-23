"use strict";
// The History tab: graphs of what the router recorded (GET /api/history/...), drawn as
// SVG without any library. Loaded before app.js, whose helpers it uses when it runs.
//
// Names come from configuration and neighbors: they are only ever put into the page as text.

const SVGNS = "http://www.w3.org/2000/svg";
const svgEl = (tag, attrs = {}, text) => {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  return e;
};
const htmlEl = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

// The graphs of each group of objects: every entry is one graph, its metrics share an axis.
// strip is a metric that is up or down, drawn as a bar under the graph.
const HIST_GROUPS = {
  system: {name: "Router", graphs: [{title: "CPU", metrics: ["cpu"]}, {title: "Memory", metrics: ["memory"]}, {title: "Tracked connections", metrics: ["conntrack"]}]},
  interface: {name: "Interfaces", graphs: [{title: "Traffic", metrics: ["rx-bps", "tx-bps"]}, {title: "Packets", metrics: ["rx-pps", "tx-pps"]},
    {title: "Errors and drops", metrics: ["errors", "drops"]}]},
  bgp: {name: "BGP neighbors", graphs: [{title: "Prefixes received", metrics: ["bgp-prefixes"], strip: "bgp-up"}]},
  igp: {name: "OSPF and IS-IS", graphs: [{title: "Adjacencies", metrics: ["adjacencies"]}]},
  routes: {name: "Routing tables", graphs: [{title: "Routes", metrics: ["routes"]}]},
  uplink: {name: "WAN uplinks", graphs: [{title: "Health", metrics: [], strip: "uplink-up"}]},
  "ip-sla": {name: "IP SLA (latency, loss)", graphs: [{title: "Round trip time", metrics: ["sla-rtt"]}, {title: "Failed probes", metrics: ["sla-loss"]}]},
  dhcp: {name: "DHCP leases", graphs: [{title: "Active leases", metrics: ["dhcp-leases"]}]},
  sensor: {name: "Temperatures", graphs: [{title: "Temperature", metrics: ["temperature"]}]},
};
const HIST_NAMES = {"rx-bps": "Input", "tx-bps": "Output", "rx-pps": "Input", "tx-pps": "Output", errors: "Errors", drops: "Drops"};
const HIST_CARDS = 24;

function histFormat(v, unit) {
  if (v === null || v === undefined) return "no data";
  let p = "";
  if (unit === "bit/s" || unit === "packets/s") for (const x of ["k", "M", "G", "T"]) { if (v < 999.5) break; v /= 1000; p = x; }
  const a = Math.abs(v), n = a > 0 && a < 0.01 ? v.toPrecision(1) : String(Number(v.toFixed(a >= 99.95 ? 0 : a >= 9.995 ? 1 : 2)));
  return n + (unit === "%" ? " %" : unit === "C" ? " °C" : " " + p + unit);
}
function histTop(v, unit) {
  if (unit === "%") return 100;
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 4, 5, 8, 10].map(m => m * p).find(t => v <= t * (1 + 1e-9)) || 10 * p;
}
function histTime(t, span) {
  const d = new Date(t * 1000);
  return span > 36 * 3600 ? d.toLocaleDateString([], {month: "short", day: "numeric"}) : d.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});
}
// ticks at round local times
function histTicks(start, end, width) {
  const steps = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 432000, 604800];
  const step = steps.find(s => (end - start) / s <= Math.max(2, width / 60)) || 604800;
  const off = new Date(start * 1000).getTimezoneOffset() * 60, out = [];
  for (let t = Math.ceil((start - off) / step) * step + off; t <= end; t += step) out.push(t);
  return out;
}

let histData = null, histTimer = 0, histSeq = 0, histOpen = new Set();
const histSel = {group: "", object: "", vrf: "*", range: "1h"};

function histInit() {
  if (histInit.done) return;
  histInit.done = true;
  for (const k of ["group", "object", "vrf", "range"]) $("#hist-" + k).onchange = e => {
    histSel[k] = e.target.value;
    if (k === "group") { histSel.object = ""; histSel.vrf = "*"; }
    if (k === "vrf") histSel.object = "";
    loadHistory();
  };
  let w = 0;
  new ResizeObserver(() => { const n = $("#hist-charts").clientWidth; if (n && n !== w) { w = n; histDraw(); } }).observe($("#hist-charts"));
  setInterval(() => {
    const every = ["1h", "6h"].includes(histSel.range) ? 10 : 60;
    if (current === "history" && !document.hidden && ++histTimer % (every / 10) === 0) loadHistory();
  }, 10000);
}

function histOptions(id, opts, value) {
  const sel = $("#hist-" + id);
  // an open list must not be replaced under the pointer
  const text = JSON.stringify(opts);
  if (sel.dataset.opts !== text) {
    sel.dataset.opts = text;
    sel.replaceChildren(...opts.map(([v, t]) => { const o = htmlEl("option", "", t); o.value = v; return o; }));
  }
  sel.value = value;
}

async function loadHistory() {
  histInit();
  const seq = ++histSeq, note = $("#hist-note");
  $("#hist-charts").classList.add("loading");
  try {
    const st = await api("/api/history");
    if (seq !== histSeq) return;
    $("#hist-filter").hidden = !st.configured;
    if (!st.configured) {
      note.textContent = "Nothing is recorded: \"history\" in the configuration turns it on.";
      histData = null; histDraw(); return;
    }
    const all = await api("/api/history/series");
    if (seq !== histSeq) return;
    const groups = Object.keys(HIST_GROUPS).filter(g => all.some(s => s.group === g));
    if (!groups.includes(histSel.group)) histSel.group = groups[0] || "system";
    const mine = all.filter(s => s.group === histSel.group);
    const vrfs = [...new Set(mine.map(s => s.vrf || ""))].sort();
    if (histSel.vrf !== "*" && !vrfs.includes(histSel.vrf)) histSel.vrf = "*";
    const shown = mine.filter(s => histSel.vrf === "*" || (s.vrf || "") === histSel.vrf);
    const objects = [...new Set(shown.map(s => s.object || ""))].filter(Boolean).sort((a, b) => a.localeCompare(b, undefined, {numeric: true}));
    if (!objects.includes(histSel.object)) histSel.object = "";
    histOptions("group", groups.map(g => [g, HIST_GROUPS[g].name]), histSel.group);
    histOptions("vrf", [["*", "All VRFs"], ...vrfs.map(v => [v, v || "default"])], histSel.vrf);
    histOptions("object", [["", "All"], ...objects.map(o => [o, o])], histSel.object);
    $("#hist-vrf").parentElement.hidden = vrfs.length < 2;
    $("#hist-object").parentElement.hidden = objects.length < 2;
    const graphs = HIST_GROUPS[histSel.group].graphs;
    const one = histSel.object !== "" || objects.length < 2;
    const used = one || histSel.group === "system" || histSel.group === "ip-sla" ? graphs : graphs.slice(0, 1);
    const q = new URLSearchParams({metric: used.flatMap(g => [...g.metrics, g.strip]).filter(Boolean).join(","), range: histSel.range,
      points: String(Math.min(400, Math.max(60, Math.floor($("#hist-charts").clientWidth / 2))))});
    if (histSel.object) q.set("object", histSel.object);
    if (histSel.vrf !== "*") q.set("vrf", histSel.vrf);
    const data = await api("/api/history/data?" + q);
    if (seq !== histSeq) return;
    histData = {...data, graphs: used};
    note.textContent = [st.clock_held ? "The clock does not fit what is recorded: waiting for it to be set." : "",
      st.refused ? `${st.refused} series are not recorded: max-series is reached.` : "",
      st.save_interval ? "" : "Kept in memory only: a restart loses it."].filter(Boolean).join(" ");
  } catch (e) {
    if (seq !== histSeq) return;
    note.textContent = e.message;
    histData = null;
  }
  histDraw();
}

function histDraw() {
  const box = $("#hist-charts"), d = histData;
  box.classList.remove("loading");
  const evs = (d && d.events) || [];
  $("#hist-events-card").hidden = !evs.length;
  table($("#hist-events"), [["Time", "", e => esc(new Date(e.time * 1000).toLocaleString())], ["Change", "text"]], evs.slice(-50).reverse());
  $("#hist-key").hidden = !d;
  if (!d) { box.replaceChildren(); return; }
  // one card for each object and graph
  const objects = new Map();
  for (const s of d.series) {
    const k = JSON.stringify([s.object || "", s.vrf || ""]);
    if (!objects.has(k)) objects.set(k, []);
    objects.get(k).push(s);
  }
  const cards = [];
  let left = 0;
  for (const list of [...objects.values()].sort((a, b) => (a[0].object || "").localeCompare(b[0].object || "", undefined, {numeric: true}))) {
    for (const g of d.graphs) {
      const lines = g.metrics.map(m => list.find(s => s.metric === m)).filter(Boolean), strip = list.find(s => s.metric === g.strip);
      if (!lines.length && !strip) continue;
      if (cards.length >= HIST_CARDS) { left++; continue; }
      cards.push([g, lines, strip]);
    }
  }
  // the width of a card is known only once the grid has its columns
  const holders = cards.map(() => htmlEl("div", "card hist"));
  if (!cards.length) holders.push(htmlEl("div", "card muted", "Nothing recorded for this choice yet."));
  if (left) holders.push(htmlEl("div", "card muted", `${left} more: choose one above.`));
  box.replaceChildren(...holders);
  const widths = holders.map(h => h.clientWidth);
  cards.forEach((c, i) => histCard(holders[i], d, widths[i], ...c));
}

function histCard(card, d, width, g, lines, strip) {
  const s0 = lines[0] || strip, head = htmlEl("div", "hist-head");
  const h = htmlEl("h2", "", (s0.object ? s0.object + " · " : "") + g.title);
  head.append(h);
  const sub = [s0.vrf ? "vrf " + s0.vrf : "", s0.label || ""].filter(Boolean).join(" · ");
  if (sub) head.append(htmlEl("span", "muted", sub));
  card.append(head);
  const unit = lines.length ? lines[0].unit : "";
  const last = s => { for (let i = s.avg.length - 1; i >= 0; i--) if (s.avg[i] !== null) return s.avg[i]; return null; };
  const legend = htmlEl("div", "hist-legend");
  lines.forEach((s, i) => {
    const item = htmlEl("span");
    if (lines.length > 1) item.append(htmlEl("i", "key s" + (i + 1)), HIST_NAMES[s.metric] + " ");
    const peak = Math.max(...s.max.filter(v => v !== null));
    item.append(htmlEl("b", "", histFormat(last(s), unit)));
    if (Number.isFinite(peak)) item.append(htmlEl("span", "muted", ` max ${histFormat(peak, unit)}`));
    legend.append(item);
  });
  if (strip) {
    const have = strip.avg.filter(v => v !== null), up = have.reduce((a, b) => a + b, 0) / (have.length || 1);
    legend.append(htmlEl("span", "", have.length ? `${last(strip) === 1 ? "✓ up" : "✕ down"} now, up ${(100 * up).toFixed(up > 0.999 && up < 1 ? 2 : 1).replace(/\.0+$/, "")} % of the time` : "no data"));
  }
  card.append(legend, histSVG(card, d, width, lines, strip, unit, g));

  // the same numbers as a table
  const key = [g.title, s0.object, s0.vrf].join("/"), det = htmlEl("details");
  det.append(htmlEl("summary", "muted", "Table"));
  const wrap = htmlEl("div", "hist-table"), tab = htmlEl("table");
  wrap.append(tab); det.append(wrap);
  const fill = () => {
    const cols = [...lines, strip].filter(Boolean);
    const rows = [];
    for (let i = d.count - 1; i >= 0; i--) if (cols.some(s => s.avg[i] !== null)) rows.push(i);
    table(tab, [["Time", "", i => esc(new Date((d.start + i * d.step) * 1000).toLocaleString())],
      ...cols.flatMap(s => s === strip ? [["Up", "", i => esc(histFormat(s.avg[i] === null ? null : 100 * s.avg[i], "%"))]]
        : [[HIST_NAMES[s.metric] || "Average", "", i => esc(histFormat(s.avg[i], unit))], ["Maximum", "", i => esc(histFormat(s.max[i], unit))]])], rows);
  };
  det.ontoggle = () => { if (det.open) { histOpen.add(key); fill(); } else histOpen.delete(key); };
  if (histOpen.has(key)) det.open = true;
  card.append(det);
}

function histSVG(card, d, cardWidth, lines, strip, unit, g) {
  const W = Math.max(220, cardWidth - 36), left = lines.length ? 62 : 8, right = 8, top = 14, plot = lines.length ? 130 : 0;
  const stripY = top + plot + (plot ? 6 : 0), stripH = strip ? 14 : 0, base = stripY + stripH, H = base + 22;
  const start = d.start, end = d.start + d.count * d.step, w = W - left - right;
  const x = t => left + w * (t - start) / (end - start), xi = i => x(start + (i + .5) * d.step);
  const svg = svgEl("svg", {width: W, height: H, viewBox: `0 0 ${W} ${H}`, tabindex: 0, role: "img",
    "aria-label": `${g.title}, ${new Date(start * 1000).toLocaleString()} to ${new Date(end * 1000).toLocaleString()}; the table below has the values`});
  const max = histTop(Math.max(0, ...lines.flatMap(s => s.max.filter(v => v !== null))), unit);
  const low = Math.min(0, ...lines.flatMap(s => s.avg.filter(v => v !== null)));  // below zero: only temperatures
  const y = v => top + plot * (1 - (v - low) / (max - low));

  // times without any data
  const ref = [...lines, strip].filter(Boolean);
  for (let i = 0; i < d.count; i++) {
    if (ref.some(s => s.avg[i] !== null)) continue;
    let j = i;
    while (j + 1 < d.count && ref.every(s => s.avg[j + 1] === null)) j++;
    svg.append(svgEl("rect", {class: "h-gap", x: x(start + i * d.step), y: top, width: w * (j - i + 1) / d.count, height: base - top}));
    i = j;
  }
  if (plot) for (let k = 0; k <= 4; k++) {
    const v = low + (max - low) * k / 4;
    svg.append(svgEl("line", {class: k ? "h-grid" : "h-axis", x1: left, x2: W - right, y1: y(v), y2: y(v)}));
    if (k % 2 === 0) svg.append(svgEl("text", {class: "h-text", x: left - 6, y: y(v) + 4, "text-anchor": "end"}, histFormat(v, unit).replace("bit/s", "b/s").replace("packets/s", "p/s").replace(/ (connections|prefixes|routes|leases|neighbors)$/, "")));
  }
  for (const t of histTicks(start, end, w)) {
    const at = x(t);
    if (at < left + 14 || at > W - 18) continue;
    svg.append(svgEl("line", {class: "h-axis", x1: at, x2: at, y1: base, y2: base + 4}),
      svgEl("text", {class: "h-text", x: at, y: base + 17, "text-anchor": "middle"}, histTime(t, end - start)));
  }
  // a step without data ends the line: gaps are never bridged
  const runs = s => {
    const out = [];
    for (let i = 0; i < d.count; i++) {
      if (s.avg[i] === null) continue;
      let j = i;
      while (j + 1 < d.count && s.avg[j + 1] !== null) j++;
      out.push([i, j]);
      i = j;
    }
    return out;
  };
  const range = (i, j) => Array.from({length: j - i + 1}, (_, k) => i + k);
  const pt = (i, v) => `${xi(i).toFixed(1)} ${y(v).toFixed(1)}`;
  lines.forEach((s, n) => {
    const cls = "s" + (n + 1);
    for (const [i, j] of runs(s)) {
      const is = range(i, j);
      if (i === j) { svg.append(svgEl("circle", {class: "h-dot " + cls, cx: xi(i), cy: y(s.avg[i]), r: 2})); continue; }
      if (is.some(k => s.max[k] > s.avg[k])) svg.append(svgEl("path", {class: "h-band " + cls,
        d: "M" + is.map(k => pt(k, s.max[k])).join("L") + "L" + is.reverse().map(k => pt(k, s.avg[k])).join("L") + "Z"}));
      svg.append(svgEl("path", {class: "h-line " + cls, d: "M" + range(i, j).map(k => pt(k, s.avg[k])).join("L")}));
    }
  });
  if (strip) for (let i = 0; i < d.count; i++) {
    const st = v => v === null ? "" : v >= 0.999 ? "up" : v <= 0.001 ? "down" : "part", k = st(strip.avg[i]);
    if (!k) continue;
    let j = i;
    while (j + 1 < d.count && st(strip.avg[j + 1]) === k) j++;
    // what is down is also lower: not told by color alone
    const h = k === "up" ? stripH : k === "part" ? stripH * .7 : stripH * .4;
    svg.append(svgEl("rect", {class: "h-" + k, x: x(start + i * d.step), y: base - h, width: Math.max(1.5, w * (j - i + 1) / d.count), height: h}));
    i = j;
  }
  // changes of state: a mark above and a line through the graph
  const s0 = lines[0] || strip;
  const evs = d.events.filter(e => e.kind === "start" || e.kind === "clock" || ((e.object || "") === (s0.object || "") && (e.vrf || "") === (s0.vrf || "")));
  for (const e of evs) {
    const at = x(e.time);
    if (at < left || at > W - right) continue;
    const cls = e.kind === "start" || e.kind === "clock" ? "note" : e.up ? "up" : "down";
    svg.append(svgEl("line", {class: "h-event " + cls, x1: at, x2: at, y1: top - 4, y2: base}),
      svgEl("path", {class: "h-mark " + cls, d: cls === "down" ? `M${at - 5} 2h10l-5 9z` : cls === "up" ? `M${at - 5} 11h10l-5-9z` : `M${at} 1l5 5-5 5-5-5z`}));
  }

  // the readout of the step under the pointer, or chosen with the arrow keys
  const hair = svgEl("line", {class: "h-hair", y1: top, y2: base, visibility: "hidden"}), tip = htmlEl("div", "hist-tip");
  tip.hidden = true;
  svg.append(hair);
  let at = -1;
  const pick = i => {
    at = Math.min(d.count - 1, Math.max(0, i));
    const t = d.start + at * d.step;
    hair.setAttribute("x1", xi(at)); hair.setAttribute("x2", xi(at)); hair.setAttribute("visibility", "visible");
    tip.replaceChildren(htmlEl("div", "muted", new Date(t * 1000).toLocaleString()));
    const row = (cls, value, name) => { const r = htmlEl("div"); if (cls) r.append(htmlEl("i", "key " + cls)); r.append(htmlEl("b", "", value), " " + name); tip.append(r); };
    lines.forEach((s, n) => {
      const m = s.max[at] !== null && s.max[at] > s.avg[at] * 1.005 ? ` (max ${histFormat(s.max[at], unit)})` : "";
      row(lines.length > 1 ? "s" + (n + 1) : "", histFormat(s.avg[at], unit), (HIST_NAMES[s.metric] || "") + m);
    });
    if (strip) row("", strip.avg[at] === null ? "no data" : strip.avg[at] >= 0.999 ? "up" : strip.avg[at] <= 0.001 ? "down" : `up ${(100 * strip.avg[at]).toFixed(0)} %`, "");
    const reach = Math.max(d.step, 6 * (end - start) / w); // a few pixels are enough to hit a mark
    evs.filter(e => Math.abs(e.time - (t + d.step / 2)) <= reach / 2 + d.step / 2).slice(-4).forEach(e =>
      tip.append(htmlEl("div", "", (e.kind === "start" || e.kind === "clock" ? "◆ " : e.up ? "▲ " : "▼ ") + e.text)));
    tip.hidden = false;
    const px = svg.offsetLeft === undefined ? 18 + xi(at) : svg.offsetLeft + xi(at);
    tip.style.top = (svg.getBoundingClientRect().top - card.getBoundingClientRect().top + 16) + "px";
    tip.style.left = Math.max(4, px + 12 + tip.offsetWidth > card.clientWidth ? px - tip.offsetWidth - 12 : px + 12) + "px";
  };
  const hide = () => { tip.hidden = true; hair.setAttribute("visibility", "hidden"); };
  svg.onpointermove = svg.onpointerdown = e => pick(Math.floor((e.clientX - svg.getBoundingClientRect().left - left) / w * d.count));
  svg.onpointerleave = svg.onblur = hide;
  svg.onfocus = () => { if (svg.matches(":focus-visible")) pick(d.count - 1); };
  svg.onkeydown = e => {
    const by = {ArrowLeft: -1, ArrowRight: 1, PageUp: -10, PageDown: 10}[e.key];
    if (by) { e.preventDefault(); pick((at < 0 ? d.count - 1 : at) + by); } else if (e.key === "Escape") hide();
  };
  const holder = htmlEl("div");
  holder.append(svg, tip);
  return holder;
}
