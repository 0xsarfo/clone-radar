// Clone Radar dashboard. No framework, no innerHTML with data: every value goes in via textContent.
"use strict";

const state = { minScore: 0, brand: "", items: new Map(), oldestId: null, es: null, pollTimer: null, brands: [] };
const $ = (id) => document.getElementById(id);
const fmt = new Intl.NumberFormat("en");
const TECH_LABEL = {
  "official-in-subdomain": "real domain as disguise",
  homoglyph: "lookalike letters",
  "lookalike-chars": "digit swap",
  typo: "typo",
  "brand-label": "brand on new domain",
  combo: "brand + words",
  subdomain: "brand as subdomain",
};

async function api(path) {
  const r = await fetch(path, { headers: { Accept: "application/json" } });
  if (!r.ok) {
    let msg = `HTTP ${r.status}`;
    try { msg = (await r.json()).detail || msg; } catch (_) { /* not JSON */ }
    throw new Error(msg);
  }
  return r.json();
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function ago(iso) {
  if (!iso) return "";
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

function utc(iso) {
  return iso ? iso.replace("T", " ").replace(/(\.\d+)?Z$/, " UTC") : "–";
}

// Render a hostname: registrable part in bold, non-ASCII lookalike characters (and swapped
// digits, for digit-swap matches) marked so the eye catches what the victim would not.
function renderDomain(node, s) {
  const host = s.unicode_hostname || s.hostname;
  const reg = s.registrable || "";
  const markDigits = (s.techniques || []).includes("lookalike-chars");
  // locate the registrable part in the unicode host by label count
  const regLabels = reg.split(".").length;
  const labels = host.split(".");
  const splitAt = Math.max(0, labels.length - regLabels);
  const sub = labels.slice(0, splitAt).join(".");
  const regText = labels.slice(splitAt).join(".");
  const add = (parent, text, inReg) => {
    for (const ch of text) {
      const odd = ch.charCodeAt(0) > 127 || (markDigits && inReg && /[0-9]/.test(ch));
      if (odd) {
        const m = el("mark", null, ch);
        m.title = ch.charCodeAt(0) > 127 ? `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}` : "digit used as a letter";
        parent.appendChild(m);
      } else {
        parent.appendChild(document.createTextNode(ch));
      }
    }
  };
  node.textContent = "";
  if (sub) add(node, sub + ".", false);
  const b = el("span", "reg");
  add(b, regText, true);
  node.appendChild(b);
  if (host !== s.hostname) node.title = s.hostname;
}

function sevClass(s) { return `sev-${s.severity || "low"}`; }

function buildItem(s, isNew) {
  const li = document.getElementById("tpl-item").content.firstElementChild.cloneNode(true);
  li.dataset.id = s.id;
  li.classList.add(sevClass(s));
  if (isNew) li.classList.add("new");
  li.querySelector(".score-n").textContent = s.score;
  renderDomain(li.querySelector(".domain"), s);
  const imit = li.querySelector(".imitates");
  imit.append("imitates ", el("strong", null, s.brand_name));
  const techs = li.querySelector(".techs");
  for (const t of s.techniques || []) techs.appendChild(el("span", "tag", TECH_LABEL[t] || t));
  const when = li.querySelector(".when");
  when.dateTime = s.logged_at || s.issued_at;
  when.textContent = ago(s.logged_at || s.issued_at);
  when.title = `Logged ${utc(s.logged_at)}`;

  const btn = li.querySelector(".expand");
  const details = li.querySelector(".details");
  const id = `d-${s.id}`;
  details.id = id;
  btn.setAttribute("aria-controls", id);
  btn.querySelector(".sr").textContent = `Details for ${s.hostname}`;
  btn.addEventListener("click", () => {
    const open = btn.getAttribute("aria-expanded") === "true";
    btn.setAttribute("aria-expanded", String(!open));
    details.hidden = open;
  });

  const reasons = li.querySelector(".reasons");
  for (const r of s.reasons || []) reasons.appendChild(el("li", null, r));
  const dl = li.querySelector(".cert");
  const rows = [
    ["Name in certificate", s.hostname],
    ["Issuer", s.issuer || "–"],
    ["Valid from", utc(s.issued_at)],
    ["Expires", utc(s.not_after)],
    ["Logged", `${utc(s.logged_at)} · ${s.is_precert ? "precertificate" : "certificate"}`],
    ["CT log", `${s.log_slug} #${fmt.format(s.log_index)}`],
    ["Serial", s.serial],
  ];
  for (const [k, v] of rows) { dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, v)); }
  const others = li.querySelector(".others");
  if (s.other_names && s.other_names.length) {
    others.append(`Also on this certificate (${s.san_count - 1}): `);
    s.other_names.slice(0, 8).forEach((n, i) => { if (i) others.append(", "); others.appendChild(el("code", null, n)); });
  } else {
    others.remove();
  }
  const a = li.querySelector(".crtsh");
  a.href = s.crtsh;
  a.textContent = `Verify ${s.registrable} on crt.sh`;
  return li;
}

function passesFilter(s) {
  return s.score >= state.minScore && (!state.brand || s.brand_id === state.brand);
}

function renderEmpty() {
  const empty = !$("feed").children.length;
  $("empty").hidden = !empty;
}

async function loadFeed(reset = true) {
  const q = new URLSearchParams({ limit: "40", min_score: String(state.minScore) });
  if (state.brand) q.set("brand", state.brand);
  if (!reset && state.oldestId) q.set("before_id", String(state.oldestId));
  const data = await api(`/api/sightings?${q}`);
  const feed = $("feed");
  if (reset) { feed.textContent = ""; state.items.clear(); state.oldestId = null; }
  for (const s of data.sightings) {
    if (state.items.has(s.id)) continue;
    state.items.set(s.id, s);
    feed.appendChild(buildItem(s, false));
    state.oldestId = state.oldestId == null ? s.id : Math.min(state.oldestId, s.id);
  }
  $("more").hidden = data.sightings.length < 40;
  renderEmpty();
}

function prepend(s) {
  if (state.items.has(s.id)) return;
  state.items.set(s.id, s);
  if (!passesFilter(s)) return;
  $("feed").prepend(buildItem(s, true));
  renderEmpty();
  $("announcer").textContent = `New lookalike: ${s.unicode_hostname} imitates ${s.brand_name}, score ${s.score}.`;
}

function setLive(on, text) {
  const live = $("live");
  live.classList.toggle("on", on);
  live.classList.toggle("off", !on);
  $("live-text").textContent = text;
}

function connectStream() {
  if (!("EventSource" in window)) return startPolling();
  const es = new EventSource("/api/stream");
  state.es = es;
  es.addEventListener("sighting", (ev) => { try { prepend(JSON.parse(ev.data)); } catch (_) { /* ignore bad event */ } });
  es.addEventListener("pulse", (ev) => {
    try {
      const p = JSON.parse(ev.data);
      setLive(true, `Live · ${p.logs} logs · ${fmt.format(Math.round(p.rate))} entries/s`);
    } catch (_) { /* ignore */ }
  });
  es.onopen = () => { if (!$("live").classList.contains("on")) setLive(true, "Live"); };
  es.onerror = () => {
    setLive(false, "Reconnecting…");
    if (es.readyState === EventSource.CLOSED) { state.es = null; startPolling(); }
  };
}

function startPolling() {
  if (state.pollTimer) return;
  state.pollTimer = setInterval(async () => {
    try {
      const data = await api("/api/sightings?limit=20");
      data.sightings.reverse().forEach(prepend);
      setLive(true, "Live (polling)");
    } catch (_) { setLive(false, "Offline"); }
  }, 10000);
}

async function loadStatus() {
  try {
    const st = await api("/api/status");
    const t = st.totals;
    $("s-entries").textContent = compact(t.entries);
    $("s-sightings").textContent = fmt.format(t.sightings);
    $("s-domains").textContent = fmt.format(t.domains);
    $("s-brands").textContent = `${fmt.format(t.brands)} / ${st.brands}`;
    $("s-backend").textContent = t.backend === "timescaledb" ? "stored in TimescaleDB" : `stored in ${t.backend}`;
    renderLogs(st);
    if (st.watcher && !state.es) setLive(true, `Live · ${st.watcher.logs.length} logs · ${fmt.format(Math.round(st.watcher.rate))} entries/s`);
  } catch (e) {
    setLive(false, "Server unreachable");
  }
}

function compact(n) {
  if (n >= 1e9) return (n / 1e9).toFixed(1) + "B";
  if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M";
  if (n >= 1e4) return Math.round(n / 1e3) + "K";
  return fmt.format(n);
}

function renderLogs(st) {
  const tbody = $("logs").querySelector("tbody");
  tbody.textContent = "";
  const rows = st.watcher ? st.watcher.logs : st.logs.map((l) => ({ slug: l.log_slug, rate: null, behind: Math.max(0, l.tree_size - l.next_index), status: "ok" }));
  for (const l of rows) {
    const tr = el("tr");
    const name = el("td", l.status === "backoff" ? "bad" : null, l.slug);
    if (l.error) name.title = l.error;
    tr.appendChild(name);
    tr.appendChild(el("td", "r", l.rate == null ? "–" : `${fmt.format(Math.round(l.rate))}/s`));
    tr.appendChild(el("td", "r", fmt.format(l.behind)));
    tbody.appendChild(tr);
  }
  if (!rows.length) {
    const tr = el("tr");
    const td = el("td", null, "No logs yet: is the watcher running?");
    td.colSpan = 3;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

async function loadBrands() {
  const data = await api("/api/brands");
  state.brands = data.brands;
  const sel = $("brand-filter");
  if (sel.options.length === 1) {
    for (const b of [...data.brands].sort((a, b) => a.name.localeCompare(b.name))) {
      const o = el("option", null, b.name);
      o.value = b.id;
      sel.appendChild(o);
    }
  }
  const list = $("brands");
  list.textContent = "";
  const ranked = [...data.brands].sort((a, b) => b.domains - a.domains || b.sightings - a.sightings).slice(0, 8);
  const max = Math.max(1, ...ranked.map((b) => b.domains));
  for (const b of ranked) {
    const li = el("li", b.domains ? null : "zero");
    const btn = el("button", null, b.name);
    btn.type = "button";
    btn.title = `Show only ${b.name}`;
    btn.addEventListener("click", () => { sel.value = b.id; sel.dispatchEvent(new Event("change")); $("feed").focus(); });
    li.appendChild(btn);
    li.appendChild(el("span", "n", b.domains ? `${fmt.format(b.domains)} ${b.domains === 1 ? "domain" : "domains"}` : "none"));
    const bar = el("span", "bar");
    const fill = el("span");
    fill.style.width = `${(100 * b.domains) / max}%`;
    bar.appendChild(fill);
    li.appendChild(bar);
    list.appendChild(li);
  }
}

async function loadChart() {
  const data = await api("/api/hourly?hours=48");
  const hours = 48;
  const now = Date.now();
  const start = now - hours * 3600e3;
  const bins = Array.from({ length: hours }, () => ({ c: 0, h: 0, m: 0 }));
  for (const b of data.buckets) {
    const i = Math.floor((Date.parse(b.bucket) - start) / 3600e3);
    if (i < 0 || i >= hours) continue;
    const k = b.severity === "critical" ? "c" : b.severity === "high" ? "h" : "m";
    bins[i][k] += Number(b.sightings);
  }
  const max = Math.max(1, ...bins.map((x) => x.c + x.h + x.m));
  const W = 480, H = 96, gap = 2, bw = W / hours - gap;
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("preserveAspectRatio", "none");
  const line = document.createElementNS(ns, "line");
  line.setAttribute("x1", "0"); line.setAttribute("x2", String(W)); line.setAttribute("y1", String(H - 0.5)); line.setAttribute("y2", String(H - 0.5));
  line.setAttribute("class", "axis");
  svg.appendChild(line);
  let total = 0;
  bins.forEach((x, i) => {
    let y = H - 1;
    for (const k of ["c", "h", "m"]) {
      if (!x[k]) continue;
      total += x[k];
      const h = Math.max(2, ((H - 6) * x[k]) / max);
      const r = document.createElementNS(ns, "rect");
      r.setAttribute("x", String(i * (bw + gap)));
      r.setAttribute("y", String(y - h));
      r.setAttribute("width", String(bw));
      r.setAttribute("height", String(h));
      r.setAttribute("class", k);
      const t = document.createElementNS(ns, "title");
      t.textContent = `${x[k]} ${k === "c" ? "critical" : k === "h" ? "high" : "medium"}, ${new Date(start + i * 3600e3).toUTCString().slice(17, 22)} UTC`;
      r.appendChild(t);
      svg.appendChild(r);
      y -= h;
    }
  });
  const box = $("chart");
  box.textContent = "";
  box.appendChild(svg);
  box.setAttribute("aria-label", `${total} lookalikes in the last 48 hours, peak ${max} in one hour`);
}

function wireFilters() {
  document.querySelectorAll(".seg button").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".seg button").forEach((x) => x.setAttribute("aria-checked", String(x === b)));
      state.minScore = Number(b.dataset.min);
      loadFeed(true).catch(showError);
    });
  });
  $("brand-filter").addEventListener("change", (e) => { state.brand = e.target.value; loadFeed(true).catch(showError); });
  $("more").addEventListener("click", () => loadFeed(false).catch(showError));
}

function wireCheck() {
  const form = $("check-form");
  const out = $("check-result");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const v = $("check-input").value.trim();
    if (!v) return;
    out.textContent = "Checking…";
    try {
      const r = await api(`/api/check?domain=${encodeURIComponent(v)}`);
      out.textContent = "";
      if (!r.matches.length) {
        out.appendChild(el("p", "clean", `${r.domain} does not imitate any brand on the watchlist.`));
        return;
      }
      for (const m of r.matches) {
        const wrap = el("div", `verdict-wrap ${sevClass(m)}`);
        const row = el("div", "verdict");
        row.appendChild(el("span", "score", String(m.score)));
        const p = el("p", "domain");
        renderDomain(p, m);
        row.appendChild(p);
        wrap.appendChild(row);
        wrap.appendChild(el("p", "meta", `Imitates ${m.brand_name}`));
        const ul = el("ul");
        m.reasons.forEach((x) => ul.appendChild(el("li", null, x)));
        wrap.appendChild(ul);
        out.appendChild(wrap);
      }
      if (r.seen_in_ct.length) out.appendChild(el("p", "meta", `Seen in CT logs ${r.seen_in_ct.length} time(s); first in this list ${ago(r.seen_in_ct[r.seen_in_ct.length - 1].issued_at)}.`));
    } catch (err) {
      out.textContent = err.message;
    }
  });
}

function showError(e) { console.error(e); }

function tickTimes() {
  document.querySelectorAll("time.when").forEach((t) => { t.textContent = ago(t.dateTime); });
}

async function main() {
  wireFilters();
  wireCheck();
  await Promise.all([loadStatus(), loadBrands().catch(showError), loadFeed(true).catch(showError), loadChart().catch(showError)]);
  connectStream();
  setInterval(loadStatus, 10000);
  setInterval(() => { loadBrands().catch(showError); loadChart().catch(showError); }, 60000);
  setInterval(tickTimes, 30000);
}

main();
