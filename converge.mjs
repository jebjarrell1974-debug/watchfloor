// CONVERGENCE — find what many independent sources are talking about at once.
//
// A single advisory is noise. Eleven national CERTs publishing on the same
// thing inside a week is a wave. This measures agreement across sources; it
// does NOT judge severity. Every score ships with the evidence that produced
// it, so the screen can always answer "why is this here".

const STOP = new Set(["the", "and", "for", "with", "multiple", "vulnerability", "vulnerabilities",
  "critical", "high", "update", "security", "advisory", "alert", "products", "product", "release",
  "releases", "patch", "patches", "flaw", "flaws", "bug", "issue", "issues", "remote", "code",
  "execution", "denial", "service", "cross", "site", "scripting", "injection", "bypass", "overflow",
  "privilege", "escalation", "disclosure", "authentication", "arbitrary", "server", "client",
  "warns", "warning", "exploited", "attacks", "attack", "new", "sur", "dans", "und", "von",
  "sarbarhet", "sarbarheter", "kritisk", "kritiska", "schwachstelle", "mehrere", "vulnerabilites",
  "vulnerabilite", "securite", "mise", "jour", "plusieurs",
  // edition/packaging words that ride along with real product names
  "enterprise", "community", "edition", "editions", "series", "plugin", "plugins", "version",
  "versions", "core", "suite", "platform", "software", "systems", "system", "manager", "management",
  "gateway", "console", "cloud", "mobile", "desktop", "studio", "framework", "library", "module",
  "updates", "advisories", "bulletin", "notice", "report", "reports", "affecting", "affected",
  "allows", "could", "lead", "leads", "found", "fixed", "patched", "released", "warned"]);

const CVE_RX = /CVE-\d{4}-\d{4,7}/gi;

function cves(text) {
  return [...new Set((String(text).match(CVE_RX) || []).map((s) => s.toUpperCase()))];
}

// KEV gives us a real vendor/product vocabulary - no NLP needed to spot that
// "PHP", "GitLab" or "Fortinet" is an entity rather than a stop word.
function vocabulary(kev) {
  const v = new Map();
  for (const r of kev?.recent || []) {
    for (const raw of [r.vendor, r.product]) {
      for (const tok of String(raw || "").toLowerCase().split(/[^a-z0-9+.]+/)) {
        if (tok.length >= 3 && !STOP.has(tok)) v.set(tok, (v.get(tok) || 0) + 1);
      }
    }
  }
  return v;
}

function tokens(title, vocab) {
  const out = new Set();
  // strip CVE ids first, or their digit groups become "topics"
  const clean = String(title).replace(CVE_RX, " ").toLowerCase();
  for (const tok of clean.split(/[^a-z0-9+.]+/)) {
    const t = tok.replace(/^\.+|\.+$/g, "");
    if (t.length < 3 || STOP.has(t)) continue;
    if (/^\d+$/.test(t)) continue;            // bare numbers are never topics
    if (/^\d/.test(t) && t.length < 5) continue;
    // Short product names are real (php, git, ssh), so accept 3-char tokens.
    // Junk does not survive the >=2-agency filter in rank().
    out.add(t);
    if (vocab.has(t)) out.add(t);
  }
  return [...out];
}

export function converge(state) {
  const vocab = vocabulary(state.kev);
  const byCve = new Map();   // cve   -> {sources:Set, agencies:Set, items:[]}
  const byTopic = new Map(); // token -> {agencies:Set, items:[], cves:Set}

  const noteCve = (id, source, agency, item) => {
    if (!byCve.has(id)) byCve.set(id, { id, sources: new Set(), agencies: new Set(), items: [] });
    const e = byCve.get(id);
    e.sources.add(source);
    if (agency) e.agencies.add(agency);
    if (item && e.items.length < 8) e.items.push(item);
  };
  const noteTopic = (tok, agency, cc, item, ids) => {
    if (!byTopic.has(tok)) byTopic.set(tok, { topic: tok, agencies: new Set(), ccs: new Set(), items: [], cves: new Set() });
    const e = byTopic.get(tok);
    e.agencies.add(agency); if (cc) e.ccs.add(cc);
    for (const c of ids || []) e.cves.add(c);
    if (e.items.length < 10) e.items.push(item);
  };

  // --- national / regional CERTs: the strongest convergence signal ---
  for (const r of state.advisories?.rows || []) {
    const ids = r.cves?.length ? r.cves : cves(r.title);
    for (const id of ids) noteCve(id, "cert", r.agency, { kind: "advisory", agency: r.agency, cc: r.cc, title: r.title, url: r.url, at: r.publishedAt });
    for (const t of tokens(r.title, vocab)) {
      noteTopic(t, r.agency, r.cc, { kind: "advisory", agency: r.agency, cc: r.cc, title: r.title, url: r.url, at: r.publishedAt }, ids);
    }
  }
  // --- the wire: press coverage is a second, independent kind of attention ---
  for (const r of state.wire?.rows || []) {
    const ids = cves(r.title);
    for (const id of ids) noteCve(id, "wire", null, { kind: "wire", agency: r.source, title: r.title, url: r.url, at: r.publishedAt });
    for (const t of tokens(r.title, vocab)) {
      noteTopic(t, "PRESS:" + r.source, null, { kind: "wire", agency: r.source, title: r.title, url: r.url, at: r.publishedAt }, ids);
    }
  }
  // --- authorities ---
  for (const r of state.kev?.recent || []) {
    noteCve(r.cve, "kev", "CISA KEV", { kind: "kev", agency: "CISA KEV", title: `${r.vendor} ${r.product} — ${r.name}`, at: r.added, epss: r.epss, due: r.due, ransomware: r.ransomware });
  }
  for (const r of state.nvd?.rows || []) {
    noteCve(r.cve, "nvd", null, { kind: "nvd", agency: "NVD", title: r.desc.slice(0, 120), at: r.published, score: r.score });
  }
  for (const r of state.ghsa?.rows || []) {
    if (r.cve) noteCve(r.cve, "ghsa", null, { kind: "ghsa", agency: "GitHub", title: r.summary, url: r.url, at: r.published, severity: r.severity });
  }
  for (const v of state.euvd?.exploited || []) {
    for (const id of v.cves || []) noteCve(id, "euvd", "ENISA", { kind: "euvd", agency: "ENISA (exploited)", title: v.desc.slice(0, 120), at: v.published });
  }
  return { byCve, byTopic, vocab };
}

// Score = how many INDEPENDENT eyes are on this, not how bad it is.
// Weights are deliberately plain so the number can be explained in one line.
export function rank(state) {
  const { byCve, byTopic } = converge(state);
  const kevSet = new Set((state.kev?.recent || []).map((r) => r.cve));
  const epss = new Map((state.kev?.recent || []).filter((r) => r.epss != null).map((r) => [r.cve, r.epss]));

  const cveRows = [...byCve.values()].map((e) => {
    const agencies = e.agencies.size, sources = e.sources.size;
    const inKev = kevSet.has(e.id), ep = epss.get(e.id) ?? null;
    const score = agencies * 3 + sources * 2 + (inKev ? 4 : 0) + (ep != null ? Math.round(ep * 6) : 0);
    const why = [];
    if (agencies) why.push(`${agencies} ${agencies === 1 ? "agency" : "agencies"}`);
    if (sources > 1) why.push(`${sources} source types`);
    if (inKev) why.push("in CISA KEV");
    if (ep != null) why.push(`${(ep * 100).toFixed(0)}% EPSS`);
    return { id: e.id, score, agencies, sources, inKev, epss: ep, why, items: e.items };
  }).filter((r) => r.agencies + r.sources > 1)
    .sort((a, b) => b.score - a.score).slice(0, 14);

  const topicRows = [...byTopic.values()].map((e) => {
    const press = [...e.agencies].filter((a) => a.startsWith("PRESS:")).length;
    const certs = e.agencies.size - press;
    const ccs = e.ccs.size;
    const score = certs * 4 + ccs * 2 + press * 2;
    const why = [];
    if (certs) why.push(`${certs} CERT${certs === 1 ? "" : "s"}`);
    if (ccs) why.push(`${ccs} ${ccs === 1 ? "country" : "countries"}`);
    if (press) why.push(`${press} outlet${press === 1 ? "" : "s"}`);
    return { topic: e.topic, score, certs, ccs, press, why,
      cves: [...e.cves].slice(0, 6), items: e.items };
  }).filter((r) => r.certs >= 2 || (r.certs >= 1 && r.press >= 2))
    .sort((a, b) => b.score - a.score).slice(0, 12);

  return { cves: cveRows, topics: topicRows, at: state.collectedAt };
}

// Everything the terminal knows about one entity, stitched across sources.
// This is the drill-down: the screen should always be able to answer "why".
export function dossier(state, kind, key) {
  const k = String(key).toLowerCase();
  const out = { kind, key, advisories: [], wire: [], kev: null, nvd: null, ghsa: [], euvd: [],
    victims: [], c2: [], countries: [], related: [] };

  const hitsCve = (text) => String(text).toUpperCase().includes(String(key).toUpperCase());

  if (kind === "cve") {
    out.kev = (state.kev?.recent || []).find((r) => r.cve.toUpperCase() === String(key).toUpperCase()) || null;
    out.nvd = (state.nvd?.rows || []).find((r) => r.cve.toUpperCase() === String(key).toUpperCase()) || null;
    out.ghsa = (state.ghsa?.rows || []).filter((r) => r.cve && hitsCve(r.cve));
    out.euvd = (state.euvd?.exploited || []).filter((v) => (v.cves || []).some(hitsCve));
    out.advisories = (state.advisories?.rows || []).filter((r) => (r.cves || []).some(hitsCve) || hitsCve(r.title));
    out.wire = (state.wire?.rows || []).filter((r) => hitsCve(r.title));
  } else if (kind === "topic") {
    const re = new RegExp(`(^|[^a-z0-9])${k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`, "i");
    out.advisories = (state.advisories?.rows || []).filter((r) => re.test(r.title));
    out.wire = (state.wire?.rows || []).filter((r) => re.test(r.title));
    out.related = (state.kev?.recent || []).filter((r) => re.test(r.vendor + " " + r.product + " " + r.name));
  } else if (kind === "actor") {
    out.victims = (state.ransom?.rows || []).filter((v) => String(v.group).toLowerCase() === k);
    out.countries = [...new Set(out.victims.map((v) => v.country))].filter((c) => c && c !== "??");
  } else if (kind === "country") {
    const cc = String(key).toUpperCase();
    out.victims = (state.ransom?.rows || []).filter((v) => v.country === cc);
    out.c2 = (state.feodo?.rows || []).filter((r) => r.country === cc);
    out.advisories = (state.advisories?.rows || []).filter((r) => r.cc === cc);
  }
  return out;
}
