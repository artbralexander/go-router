"use strict";
// bgprouter web UI: plain JS over the JSON API, no dependencies.

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const list = s => (s || "").split(/[\s,]+/).filter(Boolean);

async function api(path, opts = {}) {
  const r = await fetch(path, {...opts, headers: {"X-Requested-With": "bgprouter", "Content-Type": "application/json", ...(opts.headers || {})}});
  const text = await r.text();
  let body; try { body = JSON.parse(text); } catch { body = text; }
  if (!r.ok) throw new Error((body && body.error) || text.trim() || r.statusText);
  return body;
}
const tryApi = p => api(p).catch(() => null);

function toast(msg, ms = 3000) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => t.hidden = true, ms);
}

function table(el, cols, rows, empty = "None") {
  if (!rows || !rows.length) { el.innerHTML = `<tr><td class="muted">${empty}</td></tr>`; return; }
  el.innerHTML = "<tr>" + cols.map(c => `<th>${esc(c[0])}</th>`).join("") + "</tr>" +
    rows.map(r => "<tr>" + cols.map(c => `<td>${c[2] ? c[2](r) : esc(r[c[1]])}</td>`).join("") + "</tr>").join("");
}
function dl(el, pairs) {
  el.innerHTML = pairs.filter(p => p[1] !== undefined && p[1] !== "" && p[1] !== null)
    .map(([k, v, raw]) => `<dt>${esc(k)}</dt><dd>${raw ? v : esc(v)}</dd>`).join("");
}
const pill = (s, cls) => `<span class="pill ${cls}">${esc(s)}</span>`;
const statePill = s => pill(s, /bound|static|up|Established/i.test(s) ? "ok" : /init|fail|error|expired/i.test(s) ? "bad" : "warn");

// ---------------------------------------------------------------- tabs

let current = "status";
$$("nav button").forEach(b => b.onclick = () => show(b.dataset.tab));
function show(tab) {
  current = tab;
  $$("nav button").forEach(b => b.classList.toggle("on", b.dataset.tab === tab));
  $$("main > section").forEach(s => s.hidden = s.id !== "tab-" + tab);
  location.hash = tab;
  ({status: refreshStatus, history: loadHistory, setup: loadSetup, routing: loadRouting, advanced: loadRaw})[tab]();
}

// ---------------------------------------------------------------- status

let ifaces = [];
async function refreshStatus() {
  const [sys, wan, dns, leases, ifs, bgp, accel, ntp, mwan, vrrp, zones, acls, qos] = await Promise.all(
    ["/api/system", "/api/wan", "/api/dns", "/api/dhcp/leases", "/api/interfaces", "/api/bgp/neighbors", "/api/firewall/acceleration",
      "/api/ntp", "/api/multi-wan", "/api/vrrp", "/api/firewall/zones", "/api/firewall/access-lists", "/api/qos"].map(tryApi));
  if (sys) {
    $("#hostname").textContent = sys.hostname; $("#ver").textContent = "v" + sys.version;
    document.title = sys.hostname + " · bgprouter";
    dl($("#sys"), [["Uptime", sys.uptime], ["Router ID", sys.router_id], ["Version", sys.version + " (" + sys.go_version + ")"],
      ["Protocols", (sys.protocols || []).join(", ") || "—"], ["AS", sys.asn || ""]]);
  }
  if (wan) dl($("#wan"), [["State", statePill(wan.state), true], ["Interface", wan.interface], ["Address", wan.address],
    ["Gateway", wan.gateway], ["DNS", (wan.dns || []).join(", ")], ["Lease until", wan.lease_expires && new Date(wan.lease_expires).toLocaleString()],
    ["IPv6 prefix", wan.delegated_prefix], ["PD state", wan.pd_state], ["LAN prefixes", (wan.lan_prefixes || []).join(", ")]]);
  if (dns) dl($("#dns"), [["Listening", (dns.listen || []).join(", ")], ["Upstreams", (dns.upstreams || []).join(", ") || "none yet"],
    ["Domain", dns.domain], ["Cache", `${dns.cached} entries, ${dns.cache_hits} hits / ${dns.cache_misses} misses`]]);
  table($("#leases"), [["Address", "ip"], ["MAC", "mac"], ["Hostname", "hostname"], ["Expires in", "expires"], ["State", "state"], ["Pool", "pool"],
    ["Interface", "interface"]], leases, "No DHCP clients");
  serviceCards(ntp, mwan, vrrp, zones, acls, qos);
  if (ifs) {
    ifaces = ifs;
    table($("#ifaces"), [["Name", "name"], ["State", "", r => r.up ? pill("up", "ok") : pill("down", "bad")], ["MTU", "mtu"], ["MAC", "mac"],
      ["Addresses", "", r => esc((r.addrs || []).join("  "))]], ifs);
  }
  $("#bgp-card").hidden = !bgp;
  if (bgp) table($("#bgp"), [["Neighbor", "address"], ["Peer group", "peer_group"], ["AS", "remote_as"], ["State", "", r => statePill(r.state)], ["Up/Down", "uptime"],
    ["Prefixes received", "", r => esc(Object.entries(r.prefixes_received || {}).map(([k, v]) => k + " " + v).join(", "))],
    ["Description", "description"]], bgp);
  const used = accel && (accel.flowtable || accel.xdp || (accel.interfaces || []).length);
  $("#accel-card").hidden = !used;
  if (used) {
    const drops = (accel.xdp_statistics || []).reduce((n, x) => n + (x.counters.denied || 0) + (x.counters.implicit_deny || 0), 0);
    dl($("#accel"), [["Backends", accel.backends.join(", ")], ["Flowtable devices", (accel.flowtable_status.devices || []).join(", ") || "none"],
      ["Note", accel.flowtable_status.note], ["Dropped in XDP", String(drops)],
      ["Errors", (accel.errors || []).length ? (accel.errors.length + ", last: " + accel.errors[accel.errors.length - 1].message) : ""]]);
    table($("#accel-if"), [["Interface", "name"], ["Flowtable", "flowtable"], ["XDP", "xdp"], ["In IPv4", "in_acl"], ["In IPv6", "in_acl6"],
      ["Reason", "reason"]], accel.interfaces, "No interface is accelerated");
  }
}
// read-only panels of the services that are configured; each card stays hidden otherwise
const bytes = n => n >= 1e9 ? (n / 1e9).toFixed(1) + " GB" : n >= 1e6 ? (n / 1e6).toFixed(1) + " MB" : n >= 1e3 ? (n / 1e3).toFixed(1) + " kB" : (n || 0) + " B";
const counts = r => esc(`${r.packets || 0} packets, ${bytes(r.bytes)}`);
function serviceCards(ntp, mwan, vrrp, zones, acls, qos) {
  $("#ntp-card").hidden = !ntp;
  if (ntp) dl($("#ntp"), [["State", statePill(ntp.synchronized ? "synchronized" : "unsynchronized"), true], ["Stratum", String(ntp.stratum)],
    ["Reference", ntp.reference], ["Offset", ntp.offset_ms !== undefined ? ntp.offset_ms.toFixed(3) + " ms" : ""], ["Last update", ntp.last_update],
    ["Serving", ntp.serving ? `yes, ${ntp.served} answered, ${ntp.refused} refused` : "no"], ["Error", ntp.clock_error || ntp.serve_error]]);
  const up = (mwan && mwan.configured && mwan.uplinks) || [];
  $("#mwan-card").hidden = !up.length;
  table($("#mwan"), [["Uplink", "name"], ["Interface", "interface"], ["State", "", r => pill(r.state, r.state === "active" ? "ok" : r.state === "standby" ? "warn" : "bad")],
    ["Gateway", "", r => esc([r.gateway, r.gateway6].filter(Boolean).join(", "))], ["Weight", "weight"], ["Share v4/v6", "", r => esc(`${r.share_ipv4}% / ${r.share_ipv6}%`)],
    ["Reason", "reason"]], up);
  $("#vrrp-card").hidden = !(vrrp && vrrp.length);
  table($("#vrrp"), [["Interface", "interface"], ["Group", "id"], ["Family", "family"], ["VRF", "vrf"],
    ["State", "", r => pill(r.state, r.state === "Master" ? "ok" : r.state === "Backup" ? "warn" : "bad")],
    ["Priority", "", r => esc(r.effective_priority === r.priority ? r.priority : `${r.effective_priority} (configured ${r.priority})`)],
    ["Addresses", "", r => esc((r.addresses || []).join(", "))], ["Master", "master_address"]], vrrp || []);
  const pairs = (zones && zones.zone_pairs) || [];
  $("#zones-card").hidden = !pairs.length;
  table($("#zones"), [["Zone pair", "name"], ["Source", "source"], ["Destination", "destination"], ["Policy", "policy"],
    ["Classes", "", r => (r.classes || []).map(c => `${esc(c.class)} ${pill(c.action, c.action === "drop" ? "bad" : "ok")} ${counts(c)}`).join("<br>")]], pairs);
  const used = (acls || []).filter(a => (a.bindings || []).length);
  $("#acl-card").hidden = !used.length;
  table($("#acls"), [["Access list", "name"], ["Type", "type"], ["Applied", "", r => esc(r.bindings.join(", "))],
    ["Entries", "", r => (r.entries || []).filter(e => !e.remark).map(e => `${esc(e.sequence + " " + e.text)} <span class="muted">(${counts(e)})</span>`).join("<br>")]], used);
  const qi = (qos && qos.interfaces) || [];
  $("#qos-card").hidden = !qi.length;
  table($("#qos"), [["Interface", "interface"], ["Direction", "direction"], ["Policy", "policy"], ["Queues", "queues"],
    ["Classes", "", r => (r.classes || []).map(c => `${esc(c.path || c.class)} <span class="muted">(${counts(c)})</span>`).join("<br>")],
    ["Problem", "problem"]], qi);
}
setInterval(() => { if (current === "status" && !document.hidden) refreshStatus(); }, 5000);

// ---------------------------------------------------------------- editable tables

function editRows(id, rows) {
  const t = $("#" + id), cols = t.dataset.cols.split(",").map(c => { const i = c.indexOf(":"); return [c.slice(0, i), c.slice(i + 1)]; });
  t.innerHTML = "<tr>" + cols.map(c => `<th>${esc(c[0].replace("_", " "))}</th>`).join("") + "<th></th></tr>";
  const add = (row = {}) => {
    const tr = document.createElement("tr");
    tr.innerHTML = cols.map(([k, ph]) => ph.includes("|")
      ? `<td><select data-k="${k}">${ph.split("|").map(o => `<option${row[k] === o ? " selected" : ""}>${o}</option>`).join("")}</select></td>`
      : `<td><input data-k="${k}" placeholder="${esc(ph)}" value="${esc(row[k] ?? "")}"></td>`).join("") +
      `<td><button type="button" class="del" title="Remove">✕</button></td>`;
    $(".del", tr).onclick = () => tr.remove();
    t.appendChild(tr);
  };
  (rows || []).forEach(add);
  t.addRow = add;
}
$$("button.add").forEach(b => b.onclick = () => $("#" + b.dataset.for).addRow());
function readRows(id, numeric = []) {
  return $$("#" + id + " tr").slice(1).map(tr => {
    const o = {};
    $$("[data-k]", tr).forEach(i => { const v = i.value.trim(); if (v !== "") o[i.dataset.k] = numeric.includes(i.dataset.k) ? Number(v) : v; });
    return o;
  }).filter(o => Object.keys(o).length > 1);
}

// ---------------------------------------------------------------- setup form

let cfg = {};
const clean = o => JSON.parse(JSON.stringify(o, (k, v) =>
  v === "" || v === null || (Array.isArray(v) && !v.length) || (v && typeof v === "object" && !Array.isArray(v) && !Object.keys(v).length) ? undefined : v));

async function loadConfig() { cfg = await api("/api/config/raw"); return cfg; }

// the setup page edits port forwards on the uplink; other static NAT is left alone
const formForward = p => !!p.proto && !p.global;

async function loadSetup() {
  const [c, ifs] = await Promise.all([loadConfig(), tryApi("/api/interfaces")]);
  ifaces = ifs || ifaces;
  const f = $("#setup"), names = ifaces.filter(i => !/^(lo|Loopback\d+)$/.test(i.name)).map(i => i.name);
  const wan = c.wan || {}, firstDhcp = (c.dhcp?.interfaces || [])[0] || {};
  const lanIf = firstDhcp.name || c.firewall?.lan?.[0] || c.ra?.interfaces?.[0]?.name || names.find(n => n !== wan.interface) || "";
  const opts = sel => [""].concat(names).map(n => `<option${n === sel ? " selected" : ""} value="${esc(n)}">${esc(n || "— none —")}</option>`).join("");
  f.wan_if.innerHTML = opts(wan.interface); f.lan_if.innerHTML = opts(lanIf);
  f.wan_mode.value = wan.mode || "dhcp"; f.wan_addr.value = wan.address || ""; f.wan_gw.value = wan.gateway || "";
  f.wan_dns.value = (wan.dns || []).join(", "); f.pd.checked = !!wan.dhcpv6_pd; f.pd_len.value = wan.pd_length || "";
  const d = (c.dhcp?.interfaces || []).find(i => i.name === lanIf) || {};
  f.dhcp_on.checked = !!d.range_start; f.dhcp_start.value = d.range_start || ""; f.dhcp_end.value = d.range_end || "";
  f.dhcp_lease.value = d.lease_time || "";
  f.ra_on.checked = !!(c.ra?.interfaces || []).find(i => i.name === lanIf);
  f.dns_on.checked = !!c.dns; f.dns_domain.value = c.dns?.domain || ""; f.dns_up.value = (c.dns?.upstreams || []).join(", ");
  f.fw_on.checked = !!(c.firewall?.wan?.length); f.nat_on.checked = !!(c.firewall?.source_nat?.length); f.fw_mss.checked = !!c.firewall?.mss_clamp;
  f.fw_ft.checked = !!c.firewall?.acceleration?.flowtable;
  f.web_listen.value = c.web?.listen || ""; f.web_user.value = c.web?.username || ""; f.web_pass.value = c.web?.password || "";
  editRows("pf", (c.firewall?.port_forwards || []).filter(formForward).map(p => ({...p, dport: String(p.dport)})));
  editRows("static", d.static || []);
  syncSetup();
}
function syncSetup() {
  const f = $("#setup");
  $$(".static-only", f).forEach(e => e.hidden = f.wan_mode.value !== "static");
  const i = ifaces.find(x => x.name === f.lan_if.value);
  $("#lan-addr").textContent = i ? "Addresses: " + ((i.addrs || []).join(", ") || "none") : "";
}
$("#setup").addEventListener("change", syncSetup);

$("#setup").onsubmit = async e => {
  e.preventDefault();
  const f = e.target, c = structuredClone(cfg), lan = f.lan_if.value, wanIf = f.wan_if.value;
  if (wanIf) {
    const static_ = f.wan_mode.value === "static";
    c.wan = {...(c.wan || {}), interface: wanIf, mode: f.wan_mode.value, address: static_ ? f.wan_addr.value.trim() : "",
      gateway: static_ ? f.wan_gw.value.trim() : "", dns: list(f.wan_dns.value), dhcpv6_pd: f.pd.checked || undefined,
      pd_length: f.pd_len.value ? Number(f.pd_len.value) : undefined,
      pd_lan: f.pd.checked && lan ? [{interface: lan, subnet_id: c.wan?.pd_lan?.[0]?.subnet_id || 0}] : undefined};
  } else delete c.wan;
  const others = (c.dhcp?.interfaces || []).filter(i => i.name !== lan);
  if (f.dhcp_on.checked && lan) {
    const old = (c.dhcp?.interfaces || []).find(i => i.name === lan) || {};
    c.dhcp = {...(c.dhcp || {}), interfaces: [...others, {...old, name: lan, range_start: f.dhcp_start.value.trim(),
      range_end: f.dhcp_end.value.trim(), lease_time: f.dhcp_lease.value ? Number(f.dhcp_lease.value) : undefined, static: readRows("static")}]};
    c.dhcp.leases_file = c.dhcp.leases_file || "/var/lib/bgprouter/leases.json";
  } else if (c.dhcp) { if (others.length) c.dhcp.interfaces = others; else delete c.dhcp; }
  const raOthers = (c.ra?.interfaces || []).filter(i => i.name !== lan);
  if (f.ra_on.checked && lan) {
    const old = (c.ra?.interfaces || []).find(i => i.name === lan) || {};
    c.ra = {...(c.ra || {}), interfaces: [...raOthers, {...old, name: lan}]};
  } else if (c.ra) { if (raOthers.length) c.ra.interfaces = raOthers; else delete c.ra; }
  if (f.dns_on.checked) c.dns = {...(c.dns || {}), domain: f.dns_domain.value.trim(), upstreams: list(f.dns_up.value)};
  else delete c.dns;
  // NAT and port forwards need the inside and outside marks, as on IOS
  const forwards = readRows("pf", ["dport"]).map(p => ({...p, in: wanIf}));
  const zones = f.fw_on.checked || f.nat_on.checked || forwards.length > 0;
  const fw = c.firewall || {};
  let lists = fw.access_lists || [], sourceNAT = fw.source_nat || [];
  if (f.nat_on.checked && wanIf) {
    // keep NAT statements written in the CLI; only add one when there is none
    if (!sourceNAT.length) {
      lists = [...lists.filter(l => l.name !== "NAT-LAN"), {name: "NAT-LAN", entries: [{action: "permit", source: "any"}]}];
      sourceNAT = [{list: "NAT-LAN", interface: wanIf}];
    }
  } else {
    lists = lists.filter(l => l.name !== "NAT-LAN");
    sourceNAT = [];
  }
  c.firewall = {...fw, lan: zones && lan ? [lan] : undefined, wan: zones && wanIf ? [wanIf] : undefined,
    access_lists: lists, source_nat: sourceNAT, mss_clamp: f.fw_mss.checked || undefined,
    port_forwards: [...(fw.port_forwards || []).filter(p => !formForward(p)), ...forwards]};
  // flowtable acceleration between the LAN and WAN interfaces; XDP settings made in the CLI are kept
  const accelIfs = (c.firewall.acceleration_interfaces || []).map(a => ({...a, flowtable: [lan, wanIf].includes(a.name) ? f.fw_ft.checked || undefined : a.flowtable}));
  if (f.fw_ft.checked) for (const n of [lan, wanIf].filter(Boolean)) if (!accelIfs.find(a => a.name === n)) accelIfs.push({name: n, flowtable: true});
  c.firewall.acceleration = {...(fw.acceleration || {}), flowtable: f.fw_ft.checked || undefined,
    hardware_offload: f.fw_ft.checked ? fw.acceleration?.hardware_offload : undefined};
  c.firewall.acceleration_interfaces = accelIfs.filter(a => a.flowtable || a.xdp);
  // keep what the form does not show: TLS, more users, privilege levels, access classes, VRF
  if (f.web_listen.value.trim()) c.web = {...(c.web || {}), listen: f.web_listen.value.trim(), username: f.web_user.value.trim(), password: f.web_pass.value};
  else delete c.web;
  await save(clean(c), "#setup-err");
};

// ---------------------------------------------------------------- routing

let routes = [];
async function loadRouting() {
  const [c, rs] = await Promise.all([loadConfig(), tryApi("/api/routes")]);
  editRows("sroutes", (c.static_routes || []).map(r => ({...r, distance: r.distance ? String(r.distance) : ""})));
  routes = rs || []; drawRoutes();
}
function drawRoutes() {
  const q = $("#route-filter").value.toLowerCase();
  table($("#routes"), [["Prefix", "prefix"], ["Next hop", "", r => esc(r.next_hop === "invalid IP" ? "" : r.next_hop)], ["Interface", "interface"],
    ["Protocol", "proto"], ["Distance/metric", "", r => r.distance + "/" + r.metric]],
    routes.filter(r => !q || JSON.stringify(r).toLowerCase().includes(q)), "No routes");
}
$("#route-filter").oninput = drawRoutes;
$("#save-routes").onclick = async () => {
  const c = structuredClone(cfg);
  c.static_routes = readRows("sroutes", ["distance"]);
  await save(clean(c), "#routes-err");
};

// ---------------------------------------------------------------- raw JSON

async function loadRaw() {
  const [c, ios] = await Promise.all([loadConfig(), api("/api/config/ios").catch(e => "! " + e.message)]);
  $("#raw").value = JSON.stringify(c, null, 2);
  $("#ios").value = ios;
}
// IOS text goes to the same endpoints as JSON: the router tells them apart
$("#validate-ios").onclick = async () => {
  try { await api("/api/config/validate", {method: "POST", body: $("#ios").value}); $("#ios-err").textContent = ""; toast("Configuration is valid"); }
  catch (e) { $("#ios-err").textContent = e.message; }
};
$("#save-ios").onclick = () => save($("#ios").value, "#ios-err");
function rawBody(errSel) {
  try { return JSON.parse($("#raw").value); } catch (e) { $(errSel).textContent = "JSON: " + e.message; return null; }
}
$("#validate").onclick = async () => {
  const b = rawBody("#raw-err"); if (!b) return;
  try { await api("/api/config/validate", {method: "POST", body: JSON.stringify(b)}); $("#raw-err").textContent = ""; toast("Configuration is valid"); }
  catch (e) { $("#raw-err").textContent = e.message; }
};
$("#save-raw").onclick = async () => { const b = rawBody("#raw-err"); if (b) await save(b, "#raw-err"); };

// ---------------------------------------------------------------- save + reload

async function save(body, errSel) {
  $(errSel).textContent = "";
  try { await api("/api/config", {method: "POST", body: typeof body === "string" ? body : JSON.stringify(body)}); }
  catch (e) { $(errSel).textContent = e.message; return; }
  toast("Saved — applying…", 20000);
  await new Promise(r => setTimeout(r, 1500));
  for (let i = 0; i < 30; i++) {
    if (await tryApi("/api/system")) {
      const now = await tryApi("/api/config/raw");
      if (now && JSON.stringify(now) !== JSON.stringify(cfg) || JSON.stringify(body) === JSON.stringify(cfg)) {
        toast("Configuration applied"); show(current); return;
      }
      toast("The new configuration failed to start and was rolled back — see the router log", 8000);
      show(current); return;
    }
    await new Promise(r => setTimeout(r, 1000));
  }
  toast("Router did not come back — check the console", 8000);
}

// below privilege 15 the router refuses every change: say so and offer none
tryApi("/api/system/session").then(s => {
  if (!s || !s.privilege || s.privilege >= 15) return;
  document.body.classList.add("readonly");
  $("#ro").textContent = `Read-only (privilege ${s.privilege})`; $("#ro").hidden = false;
  $$("button.primary, button.add, button.del, #validate, #validate-ios").forEach(b => b.disabled = true);
});

show(location.hash.slice(1) || "status");
