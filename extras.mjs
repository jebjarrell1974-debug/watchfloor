// Two outside feeds, kept apart from the original sources so a
// failure here can never cost the page one of those.
//   sec  : SEC 8-K Item 1.05 filings. The company itself says it, so CONFIRMED.
//   ioda : Georgia Tech IODA country connectivity drops. CAUSE UNKNOWN, always.
//
// The request shapes and the "ignore long-running and weak events" rule are
// adapted from globalhackmap, src/lib/sources/context.ts and incidents.ts
// (https://github.com/yorkeccak/globalhackmap), MIT License, Copyright (c) 2026
// Valyu. The full notice is at the top of gear.mjs and applies here too.
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { AGENT, CONTACT, DATA } from "./settings.mjs";

// SEC asks automated visitors to say who they are, so its feed stays off until
// you put a contact address in config.json.
const UA = { "User-Agent": AGENT, Accept: "application/json" };
const DAY = 86400000;
const SWITCHES = path.join(DATA, "switches.json");
const STORE = path.join(DATA, "extras.json");
export const FEATURES = ["hits", "proof", "outages", "botnet", "attacked", "exploits", "packages"];

export async function switches() {
  let s = {};
  try { s = JSON.parse(await readFile(SWITCHES, "utf8")); } catch {}
  return Object.fromEntries(FEATURES.map((f) => [f, s[f] !== false]));
}
export async function setSwitch(name, on) {
  if (!FEATURES.includes(name) || typeof on !== "boolean") throw new Error("unknown switch");
  const s = { ...(await switches()), [name]: on };
  await writeFile(SWITCHES, JSON.stringify(s), "utf8");
  return s;
}

async function getJson(url) {
  const r = await fetch(url, { headers: UA, signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}
const day = (t) => new Date(t).toISOString().slice(0, 10);

function company(display) {
  const raw = String(display || "").split(/\s+\(/)[0].replace(/\s*\/[A-Z]{2}\/?\s*$/, "").trim();
  if (raw !== raw.toUpperCase()) return raw;
  return raw.toLowerCase().replace(/(^|[\s&-])([a-z])/g, (_, s, c) => s + c.toUpperCase());
}

export function secRows(pages) {
  const seen = new Map();
  for (const h of pages.flatMap((p) => p?.hits?.hits || [])) {
    const s = h._source || {};
    // 1.05 only. Item 8.01 is often boilerplate, so it never counts as confirmed.
    if (!(s.items || []).includes("1.05") || !s.adsh || seen.has(s.adsh)) continue;
    const cik = String(s.ciks?.[0] || "").replace(/^0+/, "");
    if (!/^\d+$/.test(cik) || !/^[\d-]+$/.test(s.adsh)) continue;
    seen.set(s.adsh, { company: company(s.display_names?.[0]), filed: s.file_date, form: s.form || "8-K",
      by: "the company, in an SEC 8-K Item 1.05 filing",
      url: `https://www.sec.gov/Archives/edgar/data/${cik}/${s.adsh.replace(/-/g, "")}/${s.adsh}-index.htm` });
  }
  return [...seen.values()].sort((a, b) => b.filed.localeCompare(a.filed));
}
async function sec() {
  if (!CONTACT) throw new Error("needs a contact address in config.json");
  const now = Date.now();
  const q = (phrase) => "https://efts.sec.gov/LATEST/search-index?q=" + encodeURIComponent(`"${phrase}"`) +
    `&forms=8-K&dateRange=custom&startdt=${day(now - 30 * DAY)}&enddt=${day(now)}`;
  const pages = [];
  for (const p of ["Item 1.05", "Material Cybersecurity Incidents"]) pages.push(await getJson(q(p)));
  if (!pages.every((p) => Array.isArray(p?.hits?.hits))) throw new Error("unexpected answer");
  return { rows: secRows(pages), windowDays: 30 };
}

export function iodaRows(events, now = Date.now() / 1000) {
  // Dozens of countries "failing" in the same few minutes on one signal is
  // IODA's own feed breaking, not the world. Seen once with 58 at a time.
  const groups = new Map();
  for (const e of events) {
    const k = e.datasource + "@" + Math.round(e.start / 600);
    if (!groups.has(k)) groups.set(k, new Set());
    groups.get(k).add(e.location);
  }
  const fault = new Set(), best = new Map();
  for (const e of events) {
    const cc = String(e.location || "").split("/")[1];
    if (!/^[A-Z]{2}$/.test(cc || "")) continue;
    if (groups.get(e.datasource + "@" + Math.round(e.start / 600)).size >= 8) { fault.add(cc); continue; }
    if (e.start < now - 3 * 86400 || !(e.score >= 5000)) continue; // chronic, or too weak to call
    const end = e.start + e.duration, p = best.get(cc);
    const row = { cc, name: e.location_name, start: new Date(e.start * 1000).toISOString(),
      hours: +(e.duration / 3600).toFixed(1), ongoing: end > now - 3600, signal: e.datasource,
      score: Math.round(e.score), cause: "unknown" };
    if (!p || (row.ongoing && !p.ongoing) || (row.ongoing === p.ongoing && row.score > p.score)) best.set(cc, row);
  }
  return { rows: [...best.values()].sort((a, b) => b.ongoing - a.ongoing || b.score - a.score).slice(0, 25), faults: fault.size };
}
async function ioda() {
  const until = Math.floor(Date.now() / 1000), from = until - 86400;
  const j = await getJson(`https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events?from=${from}&until=${until}&entityType=country&limit=1000`);
  if (!Array.isArray(j?.data)) throw new Error("unexpected answer");
  return iodaRows(j.data);
}

export async function extras() {
  try { return JSON.parse(await readFile(STORE, "utf8")); } catch { return {}; }
}

/** Never throws. A dead feed keeps its last good answer, dated, or says it has none.
 *  Kept in its own file: a failure here cannot touch state.json. */
export async function refreshExtras() {
  const sw = await switches(), old = await extras(), out = {};
  const run = async (id, on, fn, maxAgeMin) => {
    if (!on) { out[id] = { ...old[id], off: true, asOf: old[id]?.asOf || null }; return; }
    const p = old[id];
    if (p?.ok && !p.off && maxAgeMin && Date.now() - Date.parse(p.asOf) < maxAgeMin * 60000) { out[id] = p; return; }
    try { out[id] = { ok: true, asOf: new Date().toISOString(), ...(await fn()) }; }
    catch (e) {
      const error = String(e.message || e).slice(0, 100);
      out[id] = p?.rows ? { ...p, off: false, ok: false, error } : { ok: false, error, rows: [], asOf: null };
    }
  };
  await Promise.all([run("sec", sw.proof, sec, 60), run("ioda", sw.outages, ioda, 0)]);
  try { await writeFile(STORE, JSON.stringify(out), "utf8"); } catch (e) { console.error("[extras] could not save", e.message); }
  return out;
}
