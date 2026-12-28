// Live certificate-transparency stream. Every TLS cert issued on the internet,
// ~390 domains/sec. We keep NOTHING but counters and watch-term hits.
//
// A hit is a NEWLY ISSUED CERTIFICATE whose domain matches a term you watch.
// That is a lead, not a verdict — most new certs are entirely legitimate.
import { readFile } from "node:fs/promises";
import path from "node:path";
import { CERTSTREAM, DEMO, PRIVATE } from "./settings.mjs";

// There is no free public stream to lean on any more, so this needs a certstream
// server of your own. Put its address in config.json as "certstream". Without one,
// this part of the screen stays quiet and says so.
//
// THE PATH MATTERS. Most servers send full certificates on "/", which onMessage
// below ignores. This needs the "/domains-only" stream, where each message has
// message_type "dns_entries" and data as a list of names.
//
// Write 127.0.0.1 and not localhost. Some systems try IPv6 first for "localhost",
// and Node's WebSocket does not fall back to IPv4 the way curl does.
const FEED_DOWN = `your certstream server is not answering on ${CERTSTREAM}`;
const MAX_HITS = 80;

export const live = {
  connected: false,
  since: null,
  domains: 0,
  certs: 0,
  rate: 0,
  hits: [],
  hitCount: 0,
  byTier: {},
  crisis: null,
  crisisAt: null,
  terms: [],
  error: null,
  lastAt: null,      // last time a domain actually arrived — the only honest liveness signal
  attempts: 0,       // reconnect attempts since the last successful message
};

// A socket can be "open" and carry nothing (certstream.calidog.io does exactly
// that). Treat silence as death: no data for STALL_MS => fresh, not live.
export const STALL_MS = 120000;
export function isFresh() {
  return live.connected && !!live.lastAt && Date.now() - Date.parse(live.lastAt) < STALL_MS;
}

let win = [];
let ws = null;
let backoff = 1000;

async function loadTerms() {
  try {
    const j = JSON.parse(await readFile(path.join(PRIVATE, "watch.json"), "utf8"));
    // tiered form preferred; a flat `terms` array still works and lands in tier 3
    const tiers = j.tiers || { 3: j.terms || [] };
    live.terms = [];
    for (const [tier, list] of Object.entries(tiers)) {
      for (const t of list || []) {
        const s = String(t).toLowerCase().trim();
        if (s) live.terms.push({ t: s, tier: +tier });
      }
    }
    live.terms.sort((a, b) => a.tier - b.tier); // tier 1 wins when several match
  } catch {
    live.terms = [];
  }
}

// Plain substring matching produces nonsense: "evergreenhouse" contains
// "green", and "smartbank" contains "art". Require the term to sit against a token
// boundary on at least one side, where a boundary is the start or end of the
// name or any non-alphanumeric character. That still catches the squats that
// matter - "accountyourbank.example" ends "yourbank" at a dot - while
// rejecting a term buried mid-word.
const BOUND = (c) => c === undefined || !/[a-z0-9]/.test(c);

export function match(domain, terms = live.terms) {
  const d = domain.toLowerCase().replace(/^\*\./, "");
  for (const e of terms) {
    let i = d.indexOf(e.t);
    while (i !== -1) {
      if (BOUND(d[i - 1]) || BOUND(d[i + e.t.length])) return e;
      i = d.indexOf(e.t, i + 1);
    }
  }
  return null;
}

function tick() {
  const now = Date.now();
  win = win.filter((t) => now - t < 10000);
  live.rate = +(win.length / 10).toFixed(1);
}

// Browsers subscribe to a SAMPLED stream. The raw feed is ~2k/sec, which no
// DOM or socket should carry; the rain only needs enough to look alive, and
// every watch hit is forwarded regardless of sampling.
const subs = new Set();
let sampleN = 0;
export function subscribe(fn) { subs.add(fn); return () => subs.delete(fn); }
function emit(type, payload) {
  for (const fn of subs) { try { fn(type, payload); } catch {} }
}

export function onDomains(list) {
  live.certs++;
  live.domains += list.length;
  live.lastAt = new Date().toISOString();
  live.attempts = 0;
  for (let i = 0; i < list.length; i++) win.push(Date.now());
  // forward roughly 1 in 12 domains to viewers: ~40-90/sec, readable
  if (subs.size) {
    for (const d of list) {
      if (++sampleN % 12 === 0) emit("dom", d.replace(/^\*\./, "").slice(0, 70));
    }
  }
  for (const d of list) {
    const m = match(d);
    if (!m) continue;
    const dom = d.replace(/^\*\./, "");
    const dup = live.hits.find((h) => h.domain === dom);
    if (dup) { dup.seen = (dup.seen || 1) + 1; dup.at = new Date().toISOString(); continue; }
    live.hitCount++;
    live.byTier[m.tier] = (live.byTier[m.tier] || 0) + 1;
    const hit = { domain: dom, term: m.t, tier: m.tier, at: new Date().toISOString(), seen: 1 };
    live.hits.unshift(hit);
    if (live.hits.length > MAX_HITS) live.hits.length = MAX_HITS;
    // Tier 1 is a certificate on a name you own. That is the one thing on this
    // screen worth taking it over.
    if (m.tier === 1) { live.crisis = hit; live.crisisAt = hit.at; }
    emit("hit", hit);
  }
}

export async function startCertStream() {
  await loadTerms();
  setInterval(tick, 1000);
  if (DEMO) { live.connected = true; live.since = new Date().toISOString(); return; }
  if (!CERTSTREAM) { live.error = "not set up, see the README"; return; }
  // Silent-socket watchdog: open but no data for STALL_MS => drop it and reconnect.
  setInterval(() => {
    if (live.connected && ws && (!live.lastAt || Date.now() - Date.parse(live.lastAt) > STALL_MS)
        && Date.now() - (ws._openedAt || 0) > STALL_MS) {
      live.error = `open but silent >${STALL_MS / 1000}s`;
      try { ws.close(); } catch {}
    }
  }, 30000);
  connect();
}

function connect() {
  live.attempts++;
  try {
    ws = new WebSocket(CERTSTREAM);
  } catch (e) {
    live.error = String(e.message).slice(0, 100);
    return setTimeout(connect, backoff = Math.min(backoff * 2, 60000));
  }
  ws.onopen = () => {
    ws._openedAt = Date.now();
    live.connected = true;
    live.error = null;
    live.since = live.since || new Date().toISOString();
    backoff = 1000;
    console.log(`[certstream] connected, watching ${live.terms.length} terms`);
  };
  ws.onmessage = (m) => {
    let j;
    try { j = JSON.parse(m.data); } catch { return; }
    if (j.message_type === "dns_entries" && Array.isArray(j.data)) onDomains(j.data);
  };
  // Node's WebSocket hides the HTTP status of a refused handshake.
  ws.onerror = (e) => { live.error = "stream error" + (e?.message ? ": " + String(e.message).slice(0, 80) : ""); };
  ws.onclose = (e) => {
    live.connected = false;
    if (e?.code && e.code !== 1000) live.error = (live.error || "closed") + ` (close ${e.code})`;
    // Never received a single domain across several attempts => this is not a flaky
    // socket, it is a refused handshake. Say so plainly instead of "stream error".
    if (!live.lastAt && live.attempts > 3) live.error = FEED_DOWN;
    setTimeout(connect, backoff = Math.min(backoff * 2, 60000));
  };
}

export async function reloadTerms() {
  await loadTerms();
  return live.terms.length;
}
