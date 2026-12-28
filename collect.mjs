// WATCHFLOOR collector - runs server-side, no CORS, no proxies.
import { writeFile, readFile, appendFile, mkdir } from "node:fs/promises";
import path from "node:path";
import dns from "node:dns";
import { AGENT, DATA as DIR, SKIP } from "./settings.mjs";
// api.ransomware.live answers 404 over IPv6 (its v6 vhost falls through to a
// default server) but 200 over IPv4. Windows resolves IPv6 first, which is why
// the ransom collector can log HTTP 404 on one computer and work on another.
dns.setDefaultResultOrder("ipv4first");

const UA = { "User-Agent": AGENT, Accept: "*/*" };
const DAY = 86400000;

// Fuller copies of the flaws, for DOES THIS HIT ME? (gear.mjs).
// Goes to private/ only. It must never be added to `state`.
let RAW = [];
const cveUrl = (id) => "https://nvd.nist.gov/vuln/detail/" + id;

// Transient network failures are normal against a dozen public endpoints.
// Retry them before declaring a source down.
async function get(url, ms = 30000, tries = 3) {
  let last;
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(url, { headers: UA, signal: AbortSignal.timeout(ms) });
      if (!r.ok) {
        // 4xx is a real answer, not a blip — do not hammer it.
        if (r.status >= 400 && r.status < 500) throw new Error(`HTTP ${r.status}`);
        throw Object.assign(new Error(`HTTP ${r.status}`), { retry: true });
      }
      return r;
    } catch (e) {
      last = e;
      const retryable = e.retry || e.name === "TimeoutError" || /fetch failed|network|ECONN|ENOTFOUND|EAI_AGAIN/i.test(String(e.message));
      if (!retryable || i === tries - 1) break;
      await new Promise((r) => setTimeout(r, 1200 * (i + 1)));
    }
  }
  throw last;
}
const J = async (u, ms) => (await get(u, ms)).json();
const T = async (u, ms) => (await get(u, ms)).text();

function clean(s) {
  return String(s)
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/<[^>]+>/g, "")
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&nbsp;/g, " ")
    .replace(/&#8217;|&rsquo;/g, "'").replace(/&#8216;|&lsquo;/g, "'")
    .replace(/&#8220;|&ldquo;/g, '"').replace(/&#8221;|&rdquo;/g, '"')
    .replace(/&#8211;|&ndash;/g, "-").replace(/&#8212;|&mdash;/g, "-")
    .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(+d))
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\s+/g, " ").trim();
}
const iso = (s) => { const d = new Date(s); return isNaN(d) ? null : d.toISOString(); };
const ago = (d) => (Date.now() - Date.parse(d)) / DAY;

function parseFeed(xml, source) {
  const out = [];
  for (const b of xml.split(/<(?:item|entry)[\s>]/).slice(1)) {
    const pick = (t) => {
      const m = b.match(new RegExp(`<${t}[^>]*>([\\s\\S]*?)</${t}>`, "i"));
      return m ? clean(m[1]) : "";
    };
    const title = pick("title");
    let url = pick("link");
    if (!url || !/^https?:/i.test(url)) {
      const m = b.match(/<link[^>]*href="([^"]+)"/i);
      url = m ? m[1] : "";
    }
    const at = iso(pick("pubDate") || pick("published") || pick("updated")) || new Date().toISOString();
    if (title && /^https?:/i.test(url)) out.push({ source, title, url, publishedAt: at });
  }
  return out.slice(0, 20);
}

const FEEDS = [
  ["SANS ISC", "https://isc.sans.edu/rssfeed.xml"],
  ["Krebs", "https://krebsonsecurity.com/feed/"],
  ["BleepingComputer", "https://www.bleepingcomputer.com/feed/"],
  ["The Hacker News", "https://feeds.feedburner.com/TheHackersNews"],
  ["The Register", "https://www.theregister.com/security/headlines.atom"],
];

// EPSS: exploit probability, batched by CVE id (max ~100 per call).
async function epssFor(ids) {
  const scores = {};
  for (let i = 0; i < ids.length; i += 90) {
    const batch = ids.slice(i, i + 90);
    try {
      const d = await J(`https://api.first.org/data/v1/epss?cve=${batch.join(",")}`, 25000);
      for (const row of d.data || []) scores[row.cve] = { epss: +row.epss, pct: +row.percentile };
    } catch { /* partial EPSS is fine */ }
  }
  return scores;
}

const SRC = {
  async kev() {
    const d = await J("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 45000);
    const all = d.vulnerabilities || [];
    const recent = all.filter((v) => ago(v.dateAdded) <= 90)
      .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));
    for (const v of recent) RAW.push({ src: "CISA KEV", id: v.cveID, cve: v.cveID, day: v.dateAdded,
      vendor: v.vendorProject, product: v.product, title: v.vulnerabilityName, desc: v.shortDescription,
      exploited: true, ransomware: v.knownRansomwareCampaignUse === "Known", url: cveUrl(v.cveID) });
    const scores = await epssFor(recent.slice(0, 180).map((v) => v.cveID));
    const adds = {};
    for (const v of all) if (ago(v.dateAdded) <= 365) adds[v.dateAdded.slice(0, 10)] = (adds[v.dateAdded.slice(0, 10)] || 0) + 1;
    return {
      allIds: all.map((v) => v.cveID),
      catalogVersion: d.catalogVersion, total: all.length,
      ransomwareTotal: all.filter((v) => v.knownRansomwareCampaignUse === "Known").length,
      added7: all.filter((v) => ago(v.dateAdded) <= 7).length,
      added30: all.filter((v) => ago(v.dateAdded) <= 30).length,
      addsByDay: adds,
      recent: recent.slice(0, 60).map((v) => ({
        cve: v.cveID, vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName,
        added: v.dateAdded, due: v.dueDate, action: v.requiredAction,
        ransomware: v.knownRansomwareCampaignUse === "Known",
        cwes: v.cwes || [], epss: scores[v.cveID]?.epss ?? null, pct: scores[v.cveID]?.pct ?? null,
      })),
    };
  },

  async nvd() {
    const end = new Date(), start = new Date(Date.now() - 7 * DAY);
    const q = new URL("https://services.nvd.nist.gov/rest/json/cves/2.0");
    q.searchParams.set("pubStartDate", start.toISOString().slice(0, 23));
    q.searchParams.set("pubEndDate", end.toISOString().slice(0, 23));
    q.searchParams.set("cvssV3Severity", "CRITICAL");
    q.searchParams.set("resultsPerPage", "100");
    q.searchParams.set("noRejected", "");
    const d = await J(q.toString(), 45000);
    const rows = (d.vulnerabilities || []).map(({ cve }) => {
      const m = cve.metrics?.cvssMetricV31?.[0]?.cvssData || cve.metrics?.cvssMetricV30?.[0]?.cvssData || {};
      return {
        cve: cve.id, published: cve.published, score: m.baseScore ?? null,
        severity: (m.baseSeverity || "UNKNOWN").toLowerCase(), vector: m.attackVector || null,
        desc: clean((cve.descriptions || []).find((x) => x.lang === "en")?.value || "").slice(0, 240),
      };
    });
    for (const { cve } of d.vulnerabilities || []) RAW.push({ src: "NVD", id: cve.id, cve: cve.id, day: cve.published,
      desc: clean((cve.descriptions || []).find((x) => x.lang === "en")?.value || ""), url: cveUrl(cve.id) });
    return { totalResults: d.totalResults, criticalWindow: 7, rows: rows.slice(0, 60) };
  },
};

Object.assign(SRC, {
  async ghsa() {
    const d = await J("https://api.github.com/advisories?per_page=40&type=reviewed", 30000);
    for (const a of Array.isArray(d) ? d : []) for (const v of a.vulnerabilities || []) {
      const pkg = v.package?.name; if (!pkg) continue;
      RAW.push({ src: "GitHub", id: a.ghsa_id + "/" + pkg, cve: a.cve_id || a.ghsa_id, day: a.published_at, pkg,
        title: clean(a.summary), desc: clean(a.summary), url: a.html_url, fixed: v.first_patched_version || null });
    }
    return {
      rows: (Array.isArray(d) ? d : []).map((a) => ({
        id: a.ghsa_id, cve: a.cve_id, severity: (a.severity || "unknown").toLowerCase(),
        summary: clean(a.summary).slice(0, 200), url: a.html_url, published: a.published_at,
        ecosystem: a.vulnerabilities?.[0]?.package?.ecosystem || null,
        pkg: a.vulnerabilities?.[0]?.package?.name || null,
      })),
    };
  },

  async feodo() {
    const d = await J("https://feodotracker.abuse.ch/downloads/ipblocklist.json", 30000);
    const rows = (Array.isArray(d) ? d : []).map((c) => ({
      ip: c.ip_address, port: c.port, country: (c.country || "??").toUpperCase(),
      asn: c.as_number, asName: c.as_name, malware: c.malware,
      firstSeen: c.first_seen, lastOnline: c.last_online, status: c.status,
    }));
    return { rows, byCountry: tally(rows, "country"), byMalware: tally(rows, "malware") };
  },

  async ransom() {
    const d = await J("https://api.ransomware.live/v2/recentvictims", 30000);
    const rows = (Array.isArray(d) ? d : []).map((v) => ({
      victim: v.victim, group: v.group, country: (v.country || "??").toUpperCase(),
      // The link to the leak site is left out on purpose.
      sector: v.activity || null, attacked: v.attackdate || null, discovered: v.discovered || null,
    })).filter((v) => v.victim);
    return {
      rows: rows.slice(0, 120), byCountry: tally(rows, "country"),
      byGroup: tally(rows, "group"), bySector: tally(rows, "sector"),
    };
  },

  async wire() {
    const got = await Promise.allSettled(FEEDS.map(async ([n, u]) => parseFeed(await T(u, 25000), n)));
    const rows = got.flatMap((r) => (r.status === "fulfilled" ? r.value : []));
    rows.sort((a, b) => b.publishedAt.localeCompare(a.publishedAt));
    return { rows: rows.slice(0, 70), feedsOk: got.filter((r) => r.status === "fulfilled").length, feedsTotal: FEEDS.length };
  },
});

Object.assign(SRC, {
  // SANS Internet Storm Center: internet-wide attack telemetry. Moves hourly.
  async isc() {
    const ask = async (what) => {
      const a = await J("https://isc.sans.edu/api/" + what, 20000).catch(() => null);
      await new Promise((ok) => setTimeout(ok, 1000));
      return a;
    };
    const info = await ask("infocon?json"), ports = await ask("topports/records/10?json"), srcs = await ask("sources/attacks/12?json");
    if (!info && !ports && !srcs) throw new Error("no answer");
    const topPorts = ports ? Object.values(ports).map((p) => ({
      port: p.targetport ?? p.port, records: +(p.records ?? 0),
      targets: +(p.targets ?? 0), sources: +(p.sources ?? 0),
      service: p.service || null,
    })).filter((p) => p.port != null) : [];
    const rows = Array.isArray(srcs) ? srcs.map((s) => ({
      ip: s.ip, attacks: +(s.attacks ?? 0), count: +(s.count ?? 0),
      firstSeen: s.firstseen || null, lastSeen: s.lastseen || null,
    })) : [];

    // Attacker geolocation, so the map can show TOP ATTACKERS and not
    // just victims. ISC's own IP API returns `ascountry` + `asname`, free and with
    // no key — same provider as the rows above, so no new dependency.
    // ⭐ Deliberately defensive: every lookup is individually caught and the whole
    // block is caught again. A geo failure must degrade to "no country" and can
    // NEVER break the isc source — that would take the whole feed down for a
    // cosmetic feature. Worst case: byCountry is empty and the map shades victims only.
    // ⚠️ `ascountry` is the AS registration country, NOT where the attacker sits.
    try {
      // One a second: that is the limit SANS ISC asks for.
      for (const [i, r] of rows.entries()) {
        if (i) await new Promise((ok) => setTimeout(ok, 1000));
        try {
          const d = await J(`https://isc.sans.edu/api/ip/${encodeURIComponent(r.ip)}?json`, 12000);
          const o = (d && d.ip) || d || {};
          r.country = String(o.ascountry || "").toUpperCase() || null;
          r.asname = o.asname || null;
        } catch { r.country = null; r.asname = null; }
      }
    } catch { /* best-effort only */ }

    // Weighted by attack volume, not row count: one IP throwing 453 attacks matters
    // more than one throwing 12. Same {k,n} shape tally() produces, so the frontend
    // treats attackers and victims identically.
    const m = {};
    for (const r of rows) if (r.country) m[r.country] = (m[r.country] || 0) + (r.attacks || 1);
    const byCountry = Object.entries(m).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ k, n }));

    return { infocon: info?.status || null, topPorts, rows, byCountry };
  },
});

Object.assign(SRC, {
  // Nine national / regional CERTs merged into one dated stream.
  async advisories() {
    const { AGENCIES, severityOf, cvesIn } = await import("./certs.mjs");
    const got = await Promise.allSettled(AGENCIES.map(async (a) => {
      const items = parseFeed(await T(a.url, 25000), a.agency);
      return items.slice(0, a.cap).map((it) => ({
        agency: a.agency, cc: a.cc, lang: a.lang,
        title: it.title, url: it.url, publishedAt: it.publishedAt,
        severity: severityOf(it.title), cves: cvesIn(it.title),
      }));
    }));
    const rows = got.flatMap((r) => (r.status === "fulfilled" ? r.value : []));
    rows.sort((a, b) => b.publishedAt.localeCompare(a.publishedAt));
    const byAgency = tally(rows, "agency");
    return { rows: rows.slice(0, 90), byAgency,
      agenciesOk: got.filter((r) => r.status === "fulfilled").length, agenciesTotal: AGENCIES.length };
  },

  // ENISA's European Vulnerability Database. Its exploited list is the EU's
  // counterpart to CISA KEV, so the two can be compared rather than assumed equal.
  async euvd() {
    const [last, expl] = await Promise.all([
      J("https://euvdservices.enisa.europa.eu/api/lastvulnerabilities", 25000).catch(() => []),
      J("https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities", 25000).catch(() => []),
    ]);
    const norm = (v) => ({
      id: v.id, score: v.baseScore ?? null,
      published: v.datePublished || null, updated: v.dateUpdated || null,
      cves: [...new Set(String(v.aliases || "").match(/CVE-\d{4}-\d{4,7}/gi) || [])].map((s) => s.toUpperCase()),
      desc: clean(v.description || "").slice(0, 200),
    });
    const keep = (list, exploited) => { for (const v of Array.isArray(list) ? list : []) {
      const ids = [...new Set(String(v.aliases || "").match(/CVE-\d{4}-\d{4,7}/gi) || [v.id])];
      for (const c of ids) RAW.push({ src: "ENISA", id: v.id + "/" + c, cve: c.toUpperCase(),
        day: (exploited && v.exploitedSince) || v.datePublished, exploited, desc: clean(v.description || ""),
        vendor: (v.enisaIdVendor || []).map((x) => x.vendor?.name).filter(Boolean).join(" / "),
        product: (v.enisaIdProduct || []).map((x) => x.product?.name).filter(Boolean).join(" / "),
        url: "https://euvd.enisa.europa.eu/vulnerability/" + v.id });
    } };
    keep(last, false); keep(expl, true);
    return { exploited: (Array.isArray(expl) ? expl : []).map(norm),
             latest: (Array.isArray(last) ? last : []).map(norm) };
  },
});

function tally(rows, key) {
  const m = {};
  for (const r of rows) { const k = r[key]; if (k) m[k] = (m[k] || 0) + 1; }
  return Object.entries(m).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ k, n }));
}

export async function collect() {
  await mkdir(DIR, { recursive: true });
  const ids = Object.keys(SRC).filter((id) => !SKIP.includes(id));
  RAW = [];
  // The parts in more.mjs fetch alongside. refreshMore() never throws.
  const moreReady = import("./more.mjs").then((m) => m.refreshMore()).catch(() => {});
  const settled = await Promise.allSettled(ids.map((id) => SRC[id]()));

  // Never let the gear matcher cost a sweep.
  try { const { remember } = await import("./gear.mjs"); await remember(RAW); }
  catch (e) { console.error("[gear] could not save flaws", String(e.message || e).slice(0, 120)); }

  // Last-known-good per source. A source that fails after retries falls back to
  // its previous payload, LABELLED with how old it is — a blank panel is worse
  // than clearly-dated data, and silently-stale data is worse than both.
  let prev = null;
  try { prev = JSON.parse(await readFile(path.join(DIR, "state.json"), "utf8")); } catch {}

  const data = {}, sources = [];
  settled.forEach((r, i) => {
    const id = ids[i];
    if (r.status === "fulfilled") {
      data[id] = r.value;
      sources.push({ id, ok: true, count: r.value.rows?.length ?? r.value.recent?.length ?? 0 });
      return;
    }
    const err = String(r.reason?.message || r.reason).slice(0, 120);
    const fallback = prev?.[id];
    if (fallback) {
      const asOf = fallback.asOf || prev.collectedAt;
      data[id] = { ...fallback, asOf, stale: true };
      sources.push({ id, ok: false, stale: true, asOf, error: err,
        count: fallback.rows?.length ?? fallback.recent?.length ?? 0 });
    } else {
      data[id] = null;
      sources.push({ id, ok: false, stale: false, error: err, count: 0 });
    }
  });

  const state = { collectedAt: new Date().toISOString(), sources, ...data };

  // Delta: tag anything we have never seen before, so NEW is measured, not guessed.
  let seen = {};
  try { seen = JSON.parse(await readFile(path.join(DIR, "seen.json"), "utf8")); } catch {}
  const first = state.collectedAt;
  let fresh = 0;
  const mark = (rows, keyOf, ns) => {
    if (!Array.isArray(rows)) return;
    for (const r of rows) {
      const k = ns + ":" + keyOf(r);
      if (!k || k.endsWith(":undefined")) continue;
      if (!seen[k]) { seen[k] = first; fresh++; }
      r.firstSeen = seen[k];
      r.isNew = seen[k] === first;
    }
  };
  mark(data.kev?.recent, (r) => r.cve, "kev");
  mark(data.nvd?.rows, (r) => r.cve, "nvd");
  mark(data.ghsa?.rows, (r) => r.id, "ghsa");
  mark(data.ransom?.rows, (r) => r.group + "|" + r.victim, "ran");
  mark(data.wire?.rows, (r) => r.url, "wire");
  mark(data.feodo?.rows, (r) => r.ip + ":" + r.port, "c2");
  mark(data.isc?.rows, (r) => r.ip, "isc");
  mark(data.advisories?.rows, (r) => r.url, "adv");

  // Cross-check the EU's exploited list against CISA KEV. Two authorities,
  // compared rather than assumed to agree.
  if (data.euvd && data.kev?.allIds) {
    const kevSet = new Set(data.kev.allIds);
    const notInKev = [];
    for (const v of data.euvd.exploited) {
      const hits = v.cves.filter((c) => kevSet.has(c));
      v.inKev = hits.length > 0;
      if (!v.inKev && v.cves.length) notInKev.push(v);
    }
    data.euvd.exploitedTotal = data.euvd.exploited.length;
    data.euvd.notInKev = notInKev.length;
  }
  delete data.kev?.allIds; // never ship 1,754 ids to the browser
  if (state.kev) delete state.kev.allIds;
  // keep seen.json from growing without bound: drop entries older than 45 days
  const cutoff = Date.now() - 45 * DAY;
  for (const [k, v] of Object.entries(seen)) if (Date.parse(v) < cutoff) delete seen[k];
  await writeFile(path.join(DIR, "seen.json"), JSON.stringify(seen), "utf8");
  state.newThisSweep = fresh;
  state.firstEverSweep = Object.keys(seen).length === fresh;

  // Daily rollup so trends are measured, never invented.
  const stamp = state.collectedAt.slice(0, 10);
  const roll = {
    day: stamp, at: state.collectedAt,
    kevTotal: data.kev?.total ?? null, kevAdded7: data.kev?.added7 ?? null,
    criticalCves7: data.nvd?.rows?.length ?? null,
    ransomClaims: data.ransom?.rows?.length ?? null,
    c2Online: data.feodo?.rows?.length ?? null,
  };
  let hist = [];
  try { hist = JSON.parse(await readFile(path.join(DIR, "history.json"), "utf8")); } catch {}
  hist = hist.filter((h) => h.day !== stamp).concat(roll).slice(-120);
  state.history = hist;

  // Convergence is computed here so the written brief carries the same
  // finding the screen shows, rather than being a thinner copy of it.
  try {
    const { rank } = await import("./converge.mjs");
    state.converging = rank(state).topics;
  } catch { state.converging = []; }

  // Fold in the live CT stream if the server started it (same module instance).
  // Running collect.mjs standalone leaves this absent, which is correct.
  try {
    const { live, isFresh } = await import("./certstream.mjs");
    if (live.since || live.attempts) {
      const fresh = isFresh();
      state.live = { connected: live.connected, fresh, since: live.since, lastAt: live.lastAt,
        error: live.error, attempts: live.attempts,
        domains: live.domains, rate: live.rate, hitCount: live.hitCount,
        termCount: live.terms.length, hits: live.hits.slice(0, 20) };
      // The CT stream COUNTS as a source. A dead stream must never hide behind
      // "9/9 live" just because the nine sweep sources are fine.
      sources.push(fresh
        ? { id: "ct", ok: true, count: live.rate }
        : { id: "ct", ok: false, stale: false, count: 0,
            error: `${live.connected ? "open but silent" : "DISCONNECTED"}; last data ${live.lastAt || "never"}` +
              (live.error ? `; ${live.error}` : "") + `; ${live.attempts} reconnect attempts` });
    }
  } catch {}

  try {
    await moreReady;
    const { publicFields, markAges } = await import("./more.mjs");
    markAges(state);
    Object.assign(state, await publicFields(state));
  } catch (e) { console.error("[more] left out of this sweep", String(e.message || e).slice(0, 120)); }

  await writeFile(path.join(DIR, "state.json"), JSON.stringify(state), "utf8");
  await writeFile(path.join(DIR, "history.json"), JSON.stringify(hist), "utf8");
  // The same picture as one page of text. A failure here never loses a sweep.
  let brief = "ok";
  try { await writeFile(path.join(DIR, "WATCHFLOOR.md"), (await import("./brief.mjs")).brief(state), "utf8"); }
  catch (e) { brief = "FAILED: " + String(e.message || e).slice(0, 120); }

  await appendFile(path.join(DIR, "runs.log"),
    `${state.collectedAt} ok=${sources.filter((s) => s.ok).length}/${sources.length} brief=${brief} ` +
    sources.filter((s) => !s.ok).map((s) => `${s.id}:${s.error}`).join(" ") + "\n", "utf8");
  return state;
}

if (process.argv[1] && path.basename(process.argv[1]) === "collect.mjs") {
  const s = await collect();
  console.log(s.collectedAt);
  for (const x of s.sources) console.log(` ${x.ok ? "OK " : "ERR"} ${x.id.padEnd(8)} ${x.count}${x.error ? "  " + x.error : ""}`);
}
