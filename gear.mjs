// DOES THIS HIT ME?
// Matches your own gear list BY NAME against flaws the collector already fetched.
//
// Name matching only. It cannot tell which version is installed, so a match
// means CHECK YOUR VERSION and never "affected", and no match is not an all-clear.
//
// PRIVACY: gear and matches stay in private/ and in memory. Nothing in this file
// may write to state.json or data/WATCHFLOOR.md, which you might share. server.mjs
// also refuses this data to anything but this computer and your Tailscale network.
//
// The whole-word matching, the generic-word list and the "Multiple Products"
// rule are adapted from globalhackmap, src/lib/stack/products.ts
// (https://github.com/yorkeccak/globalhackmap), used under this licence:
//
// MIT License
//
// Copyright (c) 2026 Valyu
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
import { readFile, writeFile, rename, mkdir } from "node:fs/promises";
import path from "node:path";
import { PRIVATE as PRIV } from "./settings.mjs";

const GEAR = path.join(PRIV, "gear.txt");
const FLAWS = path.join(PRIV, "flaws.json");
const DAY = 86400000, KEEP = 90;

const STOP = new Set(["the", "and", "of", "for", "a", "an", "inc", "ltd", "llc", "corp", "corporation", "software", "version", "edition"]);
// Words that name a kind of thing, not a product. A name made only of these
// would match half the catalogue, so it is refused.
export const GENERIC = new Set(["agent", "api", "app", "application", "appliance", "client", "cloud", "code", "console",
  "controller", "core", "database", "desktop", "device", "devices", "driver", "enterprise", "firewall", "firmware",
  "framework", "gateway", "gateways", "group", "kernel", "library", "manager", "management", "mobile", "module",
  "multiple", "network", "networks", "os", "phone", "platform", "plugin", "portal", "product", "products", "router",
  "secure", "security", "server", "service", "services", "suite", "switch", "system", "systems", "technologies",
  "tool", "web", "wifi"]);

export function words(text) {
  return String(text ?? "").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "")
    .split(/[^a-z0-9]+/).filter((w) => w && !STOP.has(w));
}
export function hasPhrase(tokens, phrase) {
  if (!phrase.length || phrase.length > tokens.length) return false;
  for (let i = 0; i + phrase.length <= tokens.length; i++)
    if (phrase.every((w, k) => tokens[i + k] === w)) return true;
  return false;
}
const distinctive = (p) => p.some((w) => w.length >= 3 && !GENERIC.has(w));

export function parseGear(text) {
  const gear = [], checked = new Map(), refused = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const f = line.split("|").map((s) => s.trim());
    if (f[0] === "checked" && /^CVE-\d{4}-\d{4,}$/i.test(f[1] || "") && f[2] && f[3]) {
      checked.set(f[1].toUpperCase(), { proof: f[2], where: f[3] });
    } else if (f[0] === "gear" && f[1] && f[2]) {
      const phrases = [], pkgs = [];
      for (const n of f[2].split(";").map((s) => s.trim()).filter(Boolean)) {
        if (/^pkg:/i.test(n)) { pkgs.push(n.slice(4).trim().toLowerCase()); continue; }
        const p = words(n);
        if (distinctive(p)) phrases.push(p); else refused.push(n);
      }
      if (phrases.length || pkgs.length) gear.push({ name: f[1], phrases, pkgs, record: f[3] || "", where: f[4] || "" });
    } else refused.push(line.slice(0, 60));
  }
  return { gear, checked, refused };
}

// The part of a description that says WHICH product it is, before it says what
// goes wrong. "X before 1.2 contains ... when used with Y" is about X, not Y.
export function subject(desc) {
  const s = String(desc ?? "")
    .replace(/^an? .{0,60}?(?:has been|was|were) (?:found|identified|detected|determined|discovered) in /i, "");
  const cut = s.search(/\s(?:before|through|prior|up to|contains?|allows?|is vulnerable|are vulnerable|has an?|have an?|does not|do not|did not|fails?|lets?|could|may|when|that|which|where|via|because)\s|[.;:]\s|\s\(|\sv?\d+\.\d/i);
  return cut > 0 ? s.slice(0, cut) : s.slice(0, 90);
}

// "named": the source files the flaw under this product.
// "mentioned": the words only turn up in the description, so it may well be
// about something else that merely works with this product.
export function relate(g, flaw) {
  const pkg = String(flaw.pkg || "").toLowerCase();
  if (pkg && g.pkgs.some((p) => pkg === p || pkg.split(/[/:]/).pop() === p)) return "named";
  const multiple = /^\s*multiple\b/i.test(flaw.product || "");
  const filed = words(`${flaw.vendor || ""} ${flaw.product || ""}`);
  const about = words(subject(flaw.desc)), all = words(flaw.desc);
  let best = null;
  for (const p of g.phrases) {
    if (hasPhrase(filed, p)) return "named";
    if (multiple && hasPhrase(all, p)) return "named";
    if (!flaw.product && !pkg && hasPhrase(about, p)) return "named";
    if (hasPhrase(all, p)) best = "mentioned";
  }
  return best;
}

let flaws = null; // key -> normalised flaw, newest KEEP days
async function loadFlaws() {
  if (flaws) return flaws;
  try { flaws = new Map(Object.entries(JSON.parse(await readFile(FLAWS, "utf8")))); } catch { flaws = new Map(); }
  return flaws;
}
const isoDay = (d) => { const t = Date.parse(d); return isNaN(t) ? null : new Date(t).toISOString().slice(0, 10); };

/** Called by the collector with what each source returned this sweep. */
export async function remember(rows) {
  const m = await loadFlaws();
  for (const r of rows) {
    const day = isoDay(r.day);
    if (r.id && day) m.set(`${r.src}:${r.id}`, { ...r, day });
  }
  const cut = Date.now() - KEEP * DAY;
  for (const [k, v] of m) if (Date.parse(v.day) < cut) m.delete(k);
  await mkdir(PRIV, { recursive: true });
  const tmp = FLAWS + ".tmp";
  await writeFile(tmp, JSON.stringify(Object.fromEntries(m)), "utf8");
  await rename(tmp, FLAWS);
}

export function match({ gear, checked }, list, now = Date.now()) {
  const hits = new Map();
  for (const f of list) for (const g of gear) {
    const how = relate(g, f);
    if (!how) continue;
    const cve = f.cve || f.id, key = cve + "|" + g.name;
    const h = hits.get(key) || { cve, gear: g.name, record: g.record, where: g.where, how, day: f.day,
      sources: [], title: "", url: null, exploited: false, ransomware: false, fixed: null,
      checked: checked.get(cve.toUpperCase()) || null };
    if (how === "named") h.how = "named";
    if (f.day > h.day) h.day = f.day;
    if (!h.sources.includes(f.src)) h.sources.push(f.src);
    if (f.src === "CISA KEV" || !h.title) h.title = f.title || f.desc || "";
    h.url ||= f.url || null;
    h.exploited ||= !!f.exploited; h.ransomware ||= !!f.ransomware; h.fixed ||= f.fixed || null;
    hits.set(key, h);
  }
  const all = [...hits.values()].sort((a, b) => b.day.localeCompare(a.day) || a.gear.localeCompare(b.gear) || a.cve.localeCompare(b.cve));
  const cut = new Date(now - 30 * DAY).toISOString().slice(0, 10);
  const named = all.filter((h) => h.how === "named");
  return { recent: named.filter((h) => h.day >= cut), older: named.filter((h) => h.day < cut),
    mentioned: all.filter((h) => h.how === "mentioned") };
}

export async function hits() {
  const parsed = parseGear(await readFile(GEAR, "utf8").catch(() => ""));
  const list = [...(await loadFlaws()).values()];
  const count = {};
  for (const f of list) count[f.src] = (count[f.src] || 0) + 1;
  return { ...match(parsed, list), gearCount: parsed.gear.length, refused: parsed.refused, looked: count };
}
