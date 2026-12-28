// Four more parts: botnet servers, attacked right now, ready-made
// exploit listings, poisoned packages. Separate from the ten original sources,
// so nothing here can fail a sweep or change their count.
//
// Credits (also shown on the page):
//   Botnet IPs   : drb-ra/C2IntelFeeds, CC BY-NC-SA 4.0. Non-commercial use only.
//   IP countries : IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0.
//   Attacked now : OffSeq Mirage (https://mirage.offseq.com), CC BY 4.0.
//   Listings     : Metasploit, Exploit-DB and nuclei-templates INDEX FILES only.
//                  This never fetches, stores or runs an exploit or a template.
//   Packages     : GitHub Advisory Database, CC BY 4.0.
//
// PRIVACY: publicFields() ends up in state.json, which you might share. Its CVE list
// must come from the public feeds only. Never pass it CVEs from the gear matches:
// a tag for a CVE that is on no public list would give the gear away.
import { readFile, writeFile, rename } from "node:fs/promises";
import { gunzip } from "node:zlib";
import { promisify } from "node:util";
import path from "node:path";
import { switches } from "./extras.mjs";
import { AGENT, DATA as DIR } from "./settings.mjs";

const STORE = path.join(DIR, "more.json");
const UA = { "User-Agent": AGENT };
const MIN = 60000, DAY = 86400000;
const CVE = /^CVE-\d{4}-\d{4,7}$/;

async function get(url, ms = 30000) {
  const r = await fetch(url, { headers: UA, signal: AbortSignal.timeout(ms) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r;
}
async function save(file, text) { await writeFile(file + ".tmp", text); await rename(file + ".tmp", file); }
const newestOf = (list) => { let m = 0; for (const d of list) { const t = Date.parse(d); if (t > m) m = t; } return m ? new Date(m).toISOString() : null; };

// When a file on GitHub last changed. The commit feed is not the API, so it
// costs nothing from the 60 calls an hour this address shares.
async function changed(repo, branch, file) {
  try {
    const x = await (await get(`https://github.com/${repo}/commits/${branch}/${file}.atom`, 15000)).text();
    return newestOf([...x.matchAll(/<updated>([^<]+)</g)].map((m) => m[1]));
  } catch { return null; }
}

/* ── botnet servers ── */
const C2REPO = "drb-ra/C2IntelFeeds", RAW = "https://raw.githubusercontent.com/";
const TOOLS = ["ARTEX", "CyberStrikeAI", "PentAGI"];
export const ipNum = (ip) => {
  const p = String(ip).split("."); if (p.length !== 4) return null;
  let n = 0; for (const x of p) { if (!/^\d{1,3}$/.test(x) || +x > 255) return null; n = n * 256 + +x; }
  return n;
};
export function c2Parse(csv) {
  const rows = [];
  for (const line of csv.split(/\r?\n/)) {
    const [ip, port, ...rest] = line.split(",");
    if (ipNum(ip) == null || !/^\d+$/.test(port || "")) continue;
    rows.push({ ip, tool: rest.join(",").replace(/^Possible\s+/i, "").replace(/\s+IP(\s+\(Unverified\))?\s*$/i, "").trim() });
  }
  return rows;
}
async function vetted(prev) {
  const rows = c2Parse(await (await get(`${RAW}${C2REPO}/master/feeds/IPPortC2s-30day.csv`)).text());
  if (!rows.length) throw new Error("empty list");
  const ips = [...new Set(rows.map((r) => r.ip))], tools = {};
  for (const t of new Set(rows.map((r) => r.tool))) tools[t] = new Set(rows.filter((r) => r.tool === t).map((r) => r.ip)).size;
  const out = { uniqueIps: ips.length, listings: rows.length, tools, newest: await changed(C2REPO, "master", "feeds/IPPortC2s-30day.csv") || prev?.newest || null };
  try { Object.assign(out, await place(ips)); }
  catch (e) { Object.assign(out, { byCountry: [], unplaced: ips.length, placeError: String(e.message || e).slice(0, 80) }); }
  return out;
}
async function unvetted(prev) {
  const rows = c2Parse(await (await get(`${RAW}${C2REPO}/master/feeds/unverified/IPPortC2s.csv`)).text());
  if (!rows.length) throw new Error("empty list");
  // Unique IPs per tool, the same unit as the headline. Interactsh and Burp are
  // ordinary testing services, so they are not shown, and neither is the rest.
  return { tools: Object.fromEntries(TOOLS.map((t) => [t, new Set(rows.filter((r) => r.tool === t).map((r) => r.ip)).size])),
    newest: await changed(C2REPO, "master", "feeds/unverified/IPPortC2s.csv") || prev?.newest || null };
}

/* DB-IP's free monthly country file: a plain download, no account. */
const GEOFILE = path.join(DIR, "dbip-country-lite.csv.gz");
async function geoFile() {
  let have = null; try { have = JSON.parse(await readFile(GEOFILE + ".json", "utf8")); } catch {}
  const now = new Date(), month = (d) => d.toISOString().slice(0, 7);
  const want = month(now), before = month(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)));
  if (have?.month !== want && !(have && Date.now() - have.tried < DAY)) {
    for (const m of [want, before]) {
      if (have?.month === m) break;
      try {
        await save(GEOFILE, Buffer.from(await (await get(`https://download.db-ip.com/free/dbip-country-lite-${m}.csv.gz`, 45000)).arrayBuffer()));
        have = { month: m }; break;
      } catch { /* the new month can be late: try the one before */ }
    }
    if (have) { have.tried = Date.now(); await save(GEOFILE + ".json", JSON.stringify(have)); }
  }
  if (!have) throw new Error("no DB-IP file");
  return have.month;
}
async function place(ips) {
  const month = await geoFile();
  const text = (await promisify(gunzip)(await readFile(GEOFILE))).toString("latin1");
  const want = ips.map((ip) => [ipNum(ip), ip]).sort((a, b) => a[0] - b[0]), n = {};
  let i = 0, at = 0, placed = 0;
  while (i < want.length && at < text.length) { // both lists ascend, so one pass does it
    let e = text.indexOf("\n", at); if (e < 0) e = text.length;
    const [lo, hi, cc] = text.slice(at, e).trim().split(","); at = e + 1;
    const a = ipNum(lo), b = ipNum(hi); if (a == null || b == null) break; // IPv6 starts here
    while (i < want.length && want[i][0] < a) i++;
    while (i < want.length && want[i][0] <= b) { if (/^[A-Z]{2}$/.test(cc) && cc !== "ZZ") { n[cc] = (n[cc] || 0) + 1; placed++; } i++; }
  }
  return { byCountry: Object.entries(n).sort((x, y) => y[1] - x[1]).map(([k, c]) => ({ k, n: c })), unplaced: ips.length - placed, geoMonth: month };
}

/* ── attacked right now ── */
export function mirageRows(j) {
  if (!Array.isArray(j?.results)) throw new Error("unexpected answer");
  return j.results.filter((r) => CVE.test(r.key)).map((r) => ({ cve: r.key, hits: +r.hits || 0, distinctIps: +r.distinct_ips || 0,
    trend: r.trend?.mark ? String(r.trend.mark).slice(0, 20) : null, previousHits: r.trend?.prev ?? null,
    lastSeen: r.last_seen ? new Date(r.last_seen * 1000).toISOString() : null }));
}
async function mirage() {
  const j = await (await get("https://mirage.offseq.com/api/intel/top/cves")).json();
  const rows = mirageRows(j);
  return { windowDays: +j.window_days || 7, rows, newest: newestOf(rows.map((r) => r.lastSeen)) };
}

/* ── ready-made exploit listings: index files, once a day ── */
export function csvRows(text) {
  const out = []; let row = [], f = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true;
    else if (c === ",") { row.push(f); f = ""; }
    else if (c === "\n") { row.push(f.replace(/\r$/, "")); out.push(row); row = []; f = ""; }
    else f += c;
  }
  if (f || row.length) { row.push(f); out.push(row); }
  return out;
}
const put = (m, cve, k, v) => { cve = String(cve).toUpperCase(); if (CVE.test(cve)) { const l = ((m[cve] ||= {})[k] ||= []); if (l.length < 6 && !l.includes(v)) l.push(v); } };
const INDEX = {
  metasploit: async () => {
    const j = await (await get(`${RAW}rapid7/metasploit-framework/master/db/modules_metadata_base.json`, 50000)).json(), m = {};
    for (const x of Object.values(j)) {
      const k = x.type === "exploit" ? "metasploit" : x.type === "auxiliary" ? "metasploitAuxiliary" : null;
      if (k) for (const r of x.references || []) if (/^CVE-/i.test(r)) put(m, r, k, x.fullname);
    }
    return { m, newest: newestOf(Object.values(j).map((x) => x.mod_time)) };
  },
  exploitdb: async () => {
    const [head, ...rows] = csvRows(await (await get("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", 50000)).text()), m = {};
    const at = (n) => { const i = head.indexOf(n); if (i < 0) throw new Error("no column " + n); return i; };
    const [id, codes, type, added] = ["id", "codes", "type", "date_added"].map(at);
    for (const r of rows) for (const c of String(r[codes] || "").split(";")) put(m, c.trim(), "exploitDb", `EDB-${r[id]} (${r[type]})`);
    return { m, newest: newestOf(rows.map((r) => r[added])) };
  },
  nuclei: async () => {
    const t = await (await get(`${RAW}projectdiscovery/nuclei-templates/main/cves.json`, 50000)).text(), m = {};
    for (const l of t.split("\n")) if (l.trim()) { let x; try { x = JSON.parse(l); } catch { continue; } put(m, x.ID, "nucleiTemplate", String(x.file_path || x.ID)); }
    return { m, newest: await changed("projectdiscovery/nuclei-templates", "main", "cves.json") };
  },
};
const idxFile = (id) => path.join(DIR, `exploit-index-${id}.json`);
const idxMem = {};
async function buildIndex(id) {
  const { m, newest } = await INDEX[id]();
  const n = Object.keys(m).length; if (n < 100) throw new Error("index too short");
  await save(idxFile(id), JSON.stringify(m)); idxMem[id] = m;
  return { cves: n, newest };
}
export async function tagsFor(cves) {
  const st = await more(), out = {};
  for (const id of Object.keys(INDEX)) {
    if (!st[id]?.asOf || st[id].off) continue;
    if (!idxMem[id]) try { idxMem[id] = JSON.parse(await readFile(idxFile(id), "utf8")); } catch { continue; }
    for (const c of cves) if (Object.hasOwn(idxMem[id], c)) Object.assign((out[c] ||= {}), idxMem[id][c]);
  }
  return out;
}

/* ── poisoned packages ── */
export function malRows(list) {
  return list.filter((a) => a.type === "malware" && !a.withdrawn_at).map((a) => ({ id: a.ghsa_id,
    ecosystem: a.vulnerabilities?.[0]?.package?.ecosystem || "unknown",
    packages: [...new Set((a.vulnerabilities || []).map((v) => v.package?.name).filter(Boolean))].slice(0, 20),
    published: a.published_at, url: a.html_url })).filter((r) => r.packages.length);
}
async function packages(prev) {
  const cut = Date.now() - 7 * DAY, all = new Map((prev?.rows || []).map((r) => [r.id, r]));
  let url = "https://api.github.com/advisories?type=malware&per_page=100", full = false;
  // Normally one call. More only while there is a gap to fill, and never the last 30.
  for (let i = 0; i < 4 && url; i++) {
    const r = await get(url), j = await r.json();
    if (!Array.isArray(j)) throw new Error("unexpected answer");
    const oldest = Math.min(...j.map((a) => Date.parse(a.published_at)));
    const met = j.some((a) => all.has(a.ghsa_id)) && prev?.complete;
    for (const a of malRows(j)) all.set(a.id, a);
    for (const a of j) if (a.withdrawn_at) all.delete(a.ghsa_id);
    if (met || oldest < cut || j.length < 100) { full = true; break; }
    if (+(r.headers.get("x-ratelimit-remaining") ?? 0) < 30) break;
    url = (r.headers.get("link") || "").match(/<(https:\/\/api\.github\.com\/[^>]+)>;\s*rel="next"/)?.[1];
  }
  const rows = [...all.values()].filter((r) => Date.parse(r.published) >= cut).sort((a, b) => b.published.localeCompare(a.published));
  return { windowDays: 7, complete: full, rows, newest: rows[0]?.published || prev?.newest || null };
}
/** GitHub lists these in bursts. One row per ecosystem per hour, so a flood is one line. */
export function floods(rows) {
  const g = new Map();
  for (const r of rows) {
    const k = r.ecosystem + "|" + r.published.slice(0, 13), names = r.packages.map((name) => ({ name, url: r.url }));
    const e = g.get(k); if (!e) g.set(k, { ecosystem: r.ecosystem, published: r.published, names }); else e.names.push(...names);
  }
  return [...g.values()].map((e) => ({ ...e, count: e.names.length }));
}

/* ── refresh, with last good copies ── */
const FEEDS = [ // id, switch, minutes between fetches, fetcher
  ["botnet", "botnet", 180, vetted], ["unvetted", "botnet", 180, unvetted],
  ["mirage", "attacked", 60, mirage],
  ["metasploit", "exploits", 1440, () => buildIndex("metasploit")],
  ["exploitdb", "exploits", 1440, () => buildIndex("exploitdb")],
  ["nuclei", "exploits", 1440, () => buildIndex("nuclei")],
  ["packages", "packages", 30, packages],
];
export async function more() { try { return JSON.parse(await readFile(STORE, "utf8")); } catch { return {}; } }

let busy = Promise.resolve();
/** Never throws. One at a time, so a switch tap and a sweep cannot overwrite each other. */
export function refreshMore() {
  busy = busy.then(async () => {
    const sw = await switches(), old = await more(), out = {};
    await Promise.all(FEEDS.map(async ([id, name, every, fn]) => {
      const p = old[id];
      if (!sw[name]) { if (p) out[id] = { ...p, off: true }; return; }
      if (p?.ok && Date.now() - Date.parse(p.asOf) < every * MIN - 30000) { out[id] = { ...p, off: false }; return; }
      try { out[id] = { ok: true, asOf: new Date().toISOString(), ...(await fn(p)) }; }
      catch (e) { out[id] = { ...(p || { asOf: null }), off: false, ok: false, error: String(e.message || e).slice(0, 100) }; }
    }));
    await save(STORE, JSON.stringify(out));
  }).catch((e) => console.error("[more]", String(e.message || e).slice(0, 120)));
  return busy;
}

/* ── how old may a source's newest entry be before it is flagged ── */
const LIMIT = { kev: 14, nvd: 3, ghsa: 7, feodo: 7, ransom: 3, wire: 2, isc: 3, advisories: 7, euvd: 7, ct: 1,
  botnet: 2, unvetted: 2, mirage: 2, metasploit: 14, exploitdb: 30, nuclei: 14, packages: 3 };
export function age(id, newest, now = Date.now()) {
  const t = Date.parse(newest); if (isNaN(t)) return { newest: null, dataStale: null };
  return { newest: new Date(t).toISOString(), dataStale: now - t > LIMIT[id] * DAY };
}
export function markAges(state) {
  const sweep = Date.parse(state.collectedAt), pick = (rows, ...ks) => newestOf((rows || []).flatMap((r) => ks.map((k) => r[k])).filter(Boolean));
  const at = { kev: pick(state.kev?.recent, "added"), nvd: pick(state.nvd?.rows, "published"), ghsa: pick(state.ghsa?.rows, "published"),
    feodo: pick(state.feodo?.rows, "lastOnline"), ransom: pick(state.ransom?.rows, "discovered"), wire: pick(state.wire?.rows, "publishedAt"),
    isc: pick(state.isc?.rows, "lastSeen"), euvd: pick([...(state.euvd?.latest || []), ...(state.euvd?.exploited || [])], "published", "updated"), ct: state.live?.lastAt,
    // Undated advisories are stamped with the sweep time. That is not a real date.
    advisories: pick((state.advisories?.rows || []).filter((r) => Math.abs(Date.parse(r.publishedAt) - sweep) > 120000), "publishedAt") };
  for (const s of state.sources) Object.assign(s, age(s.id, at[s.id]));
}

const pageCves = (s) => [...new Set([...(s.kev?.recent || []).map((r) => r.cve), ...(s.nvd?.rows || []).map((r) => r.cve), ...(s.ghsa?.rows || []).map((r) => r.cve),
  ...(s.advisories?.rows || []).flatMap((r) => r.cves || []), ...(s.euvd?.exploited || []).flatMap((r) => r.cves || [])].filter(Boolean))];

/** New fields for the page and for state.json. Existing fields are never touched. */
export async function publicFields(state) {
  const [m, sw] = await Promise.all([more(), switches()]);
  const meta = (x) => ({ ok: !!x?.ok, asOf: x?.asOf || null, newest: x?.newest || null, error: x?.ok ? null : x?.error || "no answer yet" });
  const has = (id) => sw[FEEDS.find((f) => f[0] === id)[1]];
  const attacked = !sw.attacked ? null : { ...meta(m.mirage), windowDays: m.mirage?.windowDays || 7,
    // A saved copy older than the window can no longer say "in the last 7 days".
    rows: m.mirage?.asOf && Date.now() - Date.parse(m.mirage.asOf) < 7 * DAY ? m.mirage.rows || [] : [],
    note: "Five decoy sensors only. A CVE that is not listed is not safe.", credit: "OffSeq Mirage, CC BY 4.0" };
  const b = m.botnet, u = m.unvetted;
  return {
    botnet: !sw.botnet ? null : { ...meta(b), label: "seen in last 30 days", uniqueIps: b?.uniqueIps ?? null, listings: b?.listings ?? null, tools: b?.tools || {},
      byCountry: b?.byCountry || [], unplaced: b?.unplaced ?? null, geoMonth: b?.geoMonth || null,
      unvetted: { ...meta(u), label: "suspected, unvetted", tools: u?.tools || {} },
      credit: "C2IntelFeeds by drb-ra, CC BY-NC-SA 4.0, non-commercial use only. IP Geolocation by DB-IP, CC BY 4.0" },
    attackedNow: attacked,
    exploitTags: !sw.exploits ? null : await tagsFor([...new Set([...pageCves(state), ...(attacked?.rows || []).map((r) => r.cve)])]),
    poisonedPackages: !sw.packages ? null : { ...meta(m.packages), windowDays: 7, complete: !!m.packages?.complete,
      total: (m.packages?.rows || []).reduce((n, r) => n + r.packages.length, 0), groups: floods(m.packages?.rows || []).slice(0, 80),
      credit: "GitHub Advisory Database, CC BY 4.0" },
    moreSources: FEEDS.filter(([id]) => has(id)).map(([id]) => ({ id, ok: !!m[id]?.ok, asOf: m[id]?.asOf || null, error: m[id]?.ok ? null : m[id]?.error || "no answer yet", ...age(id, m[id]?.newest) })),
  };
}
