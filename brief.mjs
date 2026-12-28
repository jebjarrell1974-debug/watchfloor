// Writes the current picture as one page of text, data/WATCHFLOOR.md, so a person or an
// AI agent can read it without opening the screen.

const pct = (v) => (v == null ? "--" : (v * 100).toFixed(1) + "%");
const overdue = (due) => due && Date.parse(due) < Date.now();

export function brief(s) {
  const k = s.kev, r = s.ransom, f = s.feodo, w = s.wire;
  const bad = s.sources.filter((x) => !x.ok);
  const L = [];
  L.push("# WATCHFLOOR");
  L.push("");
  L.push("_Written by the Watchfloor collector after every sweep. Edits are overwritten._");
  L.push("");
  const stale = bad.filter((b) => b.stale), dead = bad.filter((b) => !b.stale);
  L.push(`**Swept:** ${s.collectedAt}  ·  **Sources:** ${s.sources.length - bad.length}/${s.sources.length} live` +
    (stale.length ? `  ·  **STALE (last good shown):** ${stale.map((b) => `${b.id} as of ${b.asOf}`).join(", ")}` : "") +
    (dead.length ? `  ·  **NO DATA:** ${dead.map((b) => `${b.id} (${b.error})`).join(", ")}` : ""));
  L.push("");

  if (k) {
    const top = k.recent.filter((v) => v.epss != null).sort((a, b) => b.epss - a.epss).slice(0, 10);
    L.push(`## Exploited in the wild`);
    L.push(`KEV catalog ${k.total} · ${k.added7} added in 7d · ${k.added30} in 30d · ${k.ransomwareTotal} ransomware-linked (${((k.ransomwareTotal / k.total) * 100).toFixed(0)}%). Catalog ${k.catalogVersion}.`);
    L.push("");
    L.push("Highest exploit probability (EPSS) among the last 90 days of KEV additions:");
    L.push("");
    L.push("| CVE | EPSS | Vendor / product | Federal due | Ransomware |");
    L.push("| --- | ---: | --- | --- | --- |");
    for (const v of top) {
      L.push(`| ${v.cve} | ${pct(v.epss)} | ${v.vendor} / ${v.product} | ${v.due || "--"}${overdue(v.due) ? " **OVERDUE**" : ""} | ${v.ransomware ? "yes" : ""} |`);
    }
    L.push("");
  }

  if (s.nvd) {
    L.push(`## New critical CVEs`);
    L.push(`${s.nvd.totalResults} CVSS v3 CRITICAL published in the last 7 days (NVD).`);
    L.push("");
  }

  if (r) {
    const unk = r.rows.filter((v) => v.country === "??").length;
    L.push(`## Ransomware claims`);
    L.push(`${r.rows.length} recent victim claims from ${r.byGroup.length} actors. ${unk} have no country attributed.`);
    L.push("");
    L.push(`**Actors:** ${r.byGroup.slice(0, 8).map((g) => `${g.k} (${g.n})`).join(", ")}`);
    L.push("");
    L.push(`**Victim countries:** ${r.byCountry.filter((c) => c.k !== "??").slice(0, 10).map((c) => `${c.k} ${c.n}`).join(", ")}`);
    L.push("");
    L.push(`**Sectors:** ${r.bySector.filter((c) => c.k !== "Not Found").slice(0, 8).map((c) => `${c.k} (${c.n})`).join(", ")}`);
    L.push("");
  }

  if (f) {
    // Feodo Tracker stopped updating in March 2026, so never call these online without the date.
    const fs = s.sources.find((x) => x.id === "feodo");
    L.push(`## Botnet C2`);
    if (s.botnet?.uniqueIps != null) L.push(`**${s.botnet.uniqueIps} unique IPs seen in the last 30 days.** Suspected, unvetted: ${Object.entries(s.botnet.unvetted.tools).map(([k, n]) => `${k} ${n}`).join(", ")}. _${s.botnet.credit}._`, "");
    L.push(`Feodo Tracker${fs?.dataStale ? ` (FROZEN, newest entry ${fs.newest.slice(0, 10)})` : ""}: ${f.rows.length} servers. Families: ${f.byMalware.map((m) => `${m.k} (${m.n})`).join(", ") || "none"}. Hosted in: ${f.byCountry.map((c) => `${c.k} ${c.n}`).join(", ") || "none"}.`);
    L.push("");
  }

  if (s.converging?.length) {
    L.push(`## Converging — what several independent sources are on at once`);
    L.push("");
    L.push("| Score | Topic | Why |");
    L.push("| ---: | --- | --- |");
    for (const t of s.converging.slice(0, 8)) {
      L.push(`| ${t.score} | **${t.topic.toUpperCase()}** | ${t.why.join(" · ")}${t.cves.length ? " · " + t.cves.slice(0, 3).join(" ") : ""} |`);
    }
    L.push("");
    L.push("_Score counts independent eyes — CERTs, countries, press outlets — not severity._");
    L.push("");
  }

  if (s.euvd?.exploitedTotal != null) {
    L.push(`## EU vs US exploited lists`);
    L.push(`ENISA's European Vulnerability Database lists ${s.euvd.exploitedTotal} actively exploited entries; ` +
      `${s.euvd.notInKev} of them are **not** in CISA KEV. Two authorities, compared rather than assumed to agree.`);
    L.push("");
  }

  if (s.advisories) {
    const a = s.advisories;
    const ccs = [...new Set(a.rows.map((r) => r.cc))];
    L.push(`## Global advisories`);
    L.push(`${a.rows.length} from ${a.agenciesOk}/${a.agenciesTotal} national and regional CERT feeds across ${ccs.length} countries: ${ccs.join(", ")}.`);
    L.push("");
    L.push("| | Agency | Advisory |");
    L.push("| --- | --- | --- |");
    for (const r of a.rows.slice(0, 15)) {
      L.push(`| ${r.cc} | ${r.agency} | [${r.title.replace(/[[\]|]/g, "")}](${r.url})${r.lang !== "en" ? ` _(${r.lang})_` : ""} |`);
    }
    L.push("");
    L.push("_Titles are as published. Nothing is machine-translated._");
    L.push("");
  }

  if (s.isc) {
    const i = s.isc;
    L.push(`## Attack telemetry`);
    L.push(`SANS ISC infocon: **${i.infocon || "unknown"}**.`);
    if (i.topPorts?.length) L.push(`Most-probed ports: ${i.topPorts.slice(0, 8).map((p) => `${p.port}${p.service ? "/" + p.service : ""} (${p.records.toLocaleString("en-US")})`).join(", ")}.`);
    if (i.rows?.length) L.push(`Most active attacking IPs: ${i.rows.slice(0, 6).map((r) => `${r.ip} (${r.attacks.toLocaleString("en-US")})`).join(", ")}.`);
    L.push("");
  }

  if (w) {
    L.push(`## Wire`);
    for (const h of w.rows.slice(0, 12)) L.push(`- **${h.source}** — [${h.title.replace(/[[\]]/g, "")}](${h.url})`);
    L.push("");
  }

  if (s.live?.since) {
    L.push(`## Certificate transparency stream`);
    // `since` is the FIRST connect, not the last state change — never print
    // "Disconnected since <since>".
    L.push((s.live.fresh ?? s.live.connected
      ? `Live (first connected ${s.live.since}). `
      : `**DOWN** — last data ${s.live.lastAt || "never"}${s.live.error ? ` (${s.live.error})` : ""}. Counters below are historical. `) +
      `${s.live.domains.toLocaleString("en-US")} domains observed at ~${s.live.rate}/sec; ` +
      `${s.live.hitCount} matched one of ${s.live.termCount} watch terms.`);
    if (s.live.hits?.length) {
      L.push("");
      L.push("Most recent matches (a new certificate is a lead, not proof of anything):");
      for (const h of s.live.hits.slice(0, 10)) L.push(`- \`${h.domain}\` — matched \`${h.term}\``);
    }
    L.push("");
  }

  L.push("---");
  L.push("Entity-scoped only: CVEs, vendors, malware families, actor groups, countries. No people data.");
  L.push("Figures are restatements of what the public sources published. Nothing here is an exploit note.");
  return L.join("\n");
}
