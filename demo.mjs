// The demo: a made-up picture, so you can look around without contacting anything.
// Every flaw, company, gang, agency, address and number here is invented. The
// addresses are from ranges reserved for documentation, and the names use .example.
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { rank } from "./converge.mjs";
import { onDomains } from "./certstream.mjs";
import { DATA } from "./settings.mjs";

let seed = 11;
const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
const pick = (a) => a[Math.floor(rnd() * a.length)];
const int = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1));
const HOUR = 3600000, DAY = 24 * HOUR;
const ago = (ms) => new Date(Date.now() - ms).toISOString();
const day = (d) => ago(d * DAY).slice(0, 10);
const cve = (n) => `CVE-2099-${10000 + n}`;
const LINK = "https://example.com/";

const VENDORS = [["Northgate", "Edge Gateway"], ["Bluefin", "Mail Server"], ["Copperline", "Print Manager"], ["Quillstack", "CMS"],
  ["Harborlight", "Backup Agent"], ["Tangent", "VPN Client"], ["Ironleaf", "Router OS"], ["Marlow", "File Transfer"]];
const WHAT = ["Command Injection", "Authentication Bypass", "Path Traversal", "Use After Free", "Deserialization", "Improper Access Control"];
const GANGS = ["paper lantern", "gravel", "NightFerry", "0ldBell", "Saltbox", "quietfox"];
const SECTORS = ["Manufacturing", "Healthcare", "Education", "Construction", "Retail", "Technology", null];
const FIRMS = ["Alder & Finch", "Cobalt Bakery", "Dunmore Freight", "Eastwick Dental", "Fernhill School", "Granite Legal", "Hollow Creek Farms",
  "Juniper Tile", "Kestrel Tools", "Larkspur Clinic", "Mossbank Hotels", "Oakridge Motors", "Pinecrest Water", "Redwing Paper", "Silverbrook Foods"];
const PLACES = ["US", "US", "US", "GB", "DE", "FR", "BR", "IT", "CA", "AU", "IN", "JP", "ES", "MX", "ZA", "??"];
const CERTS = [["GB", 7], ["FR", 9], ["DE", 11], ["CA", 5], ["AU", 4], ["JP", 6], ["SE", 3], ["IE", 3], ["SG", 5], ["US", 6]];

const tally = (rows, key) => { const m = {}; for (const r of rows) if (r[key]) m[r[key]] = (m[r[key]] || 0) + 1;
  return Object.entries(m).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ k, n })); };

export function picture() {
  seed = 11;
  const recent = Array.from({ length: 24 }, (_, i) => { const [vendor, product] = VENDORS[i % 8], epss = +(rnd() ** 3).toFixed(4);
    return { cve: cve(i), vendor, product, name: `${vendor} ${product} ${pick(WHAT)} Vulnerability`, added: day(i * 1.6), due: day(i * 1.6 - 21),
      action: "Install the update from the vendor, or stop using the product.", ransomware: i % 6 === 1, cwes: [], epss, pct: null, isNew: i === 0 }; });
  const nvd = Array.from({ length: 20 }, (_, i) => { const [v, p] = VENDORS[(i * 3) % 8];
    return { cve: cve(40 + i), published: ago(i * 8 * HOUR), score: pick([9.1, 9.8, 10]), severity: "critical", vector: "NETWORK", desc: `${v} ${p} before 4.${i} contains a flaw that lets a remote attacker run code.` }; });
  const ransom = Array.from({ length: 60 }, (_, i) => ({ victim: `${FIRMS[i % 15]}${i > 14 ? " " + pick(["Group", "Partners", "North", "Holdings"]) : ""}`,
    group: pick(GANGS), country: pick(PLACES), sector: pick(SECTORS), attacked: ago(i * 2.6 * HOUR), discovered: ago(i * 2.6 * HOUR), isNew: i < 2 }));
  const advisories = CERTS.flatMap(([cc, n]) => Array.from({ length: n }, (_, i) => { const hot = i < 2, [v, p] = hot ? VENDORS[i * 4] : pick(VENDORS);
    return { agency: `Demo CERT ${cc}`, cc, lang: "en", title: `${v} ${p}: ${pick(WHAT).toLowerCase()}${hot ? ` (${cve(i * 4)})` : ""}`, url: LINK,
      publishedAt: ago(rnd() * 6 * DAY), severity: pick(["critical", "high", null]), cves: hot ? [cve(i * 4)] : [], isNew: false }; }))
    .sort((a, b) => b.publishedAt.localeCompare(a.publishedAt));
  const wire = Array.from({ length: 16 }, (_, i) => { const [v, p] = VENDORS[i % 8];
    return { source: pick(["Demo Wire", "Sample Post", "Made-up Times"]), url: LINK, publishedAt: ago(i * 3 * HOUR),
      title: pick([`${v} fixes a flaw in ${p} that attackers already use`, `What we know about the ${v} ${p} attacks`, `${pick(FIRMS)} says its systems are back after an outage`]) }; });
  const feodo = Array.from({ length: 5 }, (_, i) => ({ ip: `198.51.100.${10 + i}`, port: 443, country: pick(["US", "DE", "NL"]), asn: 64500 + i, asName: "Example Hosting", malware: "DemoBot",
    firstSeen: day(200), lastOnline: day(1), status: "online" }));
  const attackers = Array.from({ length: 12 }, (_, i) => ({ ip: `203.0.113.${20 + i}`, attacks: int(40, 460), count: 0, firstSeen: day(9), lastSeen: day(0), country: pick(["US", "NL", "CN", "RU", "BR", "VN"]), asname: "Example Net" }));
  const by = {}; for (const a of attackers) by[a.country] = (by[a.country] || 0) + a.attacks;
  const state = {
    demo: true, collectedAt: ago(4 * 60000), newThisSweep: 3, firstEverSweep: false,
    kev: { catalogVersion: "demo", total: 1480, ransomwareTotal: 301, added7: 5, added30: 19, recent },
    nvd: { totalResults: 87, criticalWindow: 7, rows: nvd }, ghsa: { rows: [] },
    feodo: { rows: feodo, byCountry: tally(feodo, "country"), byMalware: tally(feodo, "malware") },
    ransom: { rows: ransom, byCountry: tally(ransom, "country"), byGroup: tally(ransom, "group"), bySector: tally(ransom, "sector") },
    wire: { rows: wire, feedsOk: 3, feedsTotal: 3 },
    isc: { infocon: "green", topPorts: [], rows: attackers, byCountry: Object.entries(by).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ k, n })) },
    advisories: { rows: advisories, byAgency: tally(advisories, "agency"), agenciesOk: CERTS.length, agenciesTotal: CERTS.length },
    euvd: { exploited: [], latest: [], exploitedTotal: 12, notInKev: 3 },
    history: Array.from({ length: 45 }, (_, i) => ({ day: day(44 - i), kevAdded7: int(2, 9), criticalCves7: int(40, 99), ransomClaims: int(50, 110), c2Online: int(3, 8) })),
  };
  state.sources = ["kev", "nvd", "ghsa", "feodo", "ransom", "wire", "isc", "advisories", "euvd"].map((id) => ({ id, ok: true, dataStale: false, newest: ago(HOUR),
    count: state[id].rows?.length ?? state[id].recent?.length ?? 0 }));
  state.sources[4] = { ...state.sources[4], ok: false, stale: true, asOf: ago(5 * HOUR), error: "HTTP 503 (demo)" };
  state.sources[3] = { ...state.sources[3], dataStale: true, newest: ago(20 * DAY) };
  state.converging = rank(state).topics;
  return state;
}

export async function prepare() {
  const s = picture(), ok = { ok: true, asOf: ago(20 * 60000), newest: ago(2 * HOUR) };
  const hit = (n, hits, ips, mark) => ({ cve: cve(n), hits, distinctIps: ips, trend: mark, previousHits: null, lastSeen: ago(3 * HOUR) });
  const pkg = (id, ecosystem, h, ...packages) => ({ id, ecosystem, packages, published: ago(h * HOUR), url: LINK });
  const flaw = (n, d, o = {}) => ({ src: "CISA KEV", id: cve(n), cve: cve(n), day: day(d), vendor: VENDORS[n % 8][0], product: VENDORS[n % 8][1],
    title: s.kev.recent[n].name, desc: "", exploited: true, ransomware: s.kev.recent[n].ransomware, url: LINK, ...o });
  const files = {
    "state.json": s,
    "switches.json": {},
    "extras.json": {
      sec: { ...ok, windowDays: 30, rows: [{ company: "Dunmore Freight Inc", filed: day(3), form: "8-K", by: "the company", url: LINK }, { company: "Cobalt Bakery Corp", filed: day(12), form: "8-K", by: "the company", url: LINK }] },
      ioda: { ...ok, faults: 0, rows: [{ cc: "IS", name: "Iceland", start: ago(5 * HOUR), hours: 5, ongoing: true, signal: "bgp", score: 9000, cause: "unknown" }, { cc: "UY", name: "Uruguay", start: ago(19 * HOUR), hours: 2.4, ongoing: false, signal: "bgp", score: 7000, cause: "unknown" }] } },
    "more.json": {
      botnet: { ...ok, uniqueIps: 214, listings: 260, tools: { DemoBot: 120, SampleRAT: 94 }, byCountry: [["US", 70], ["DE", 41], ["NL", 38], ["SG", 27], ["FR", 21], ["JP", 12]].map(([k, n]) => ({ k, n })), unplaced: 5, geoMonth: "demo" },
      unvetted: { ...ok, tools: { DemoAgent: 6 } },
      mirage: { ...ok, windowDays: 7, rows: [hit(0, 412, 31, "up"), hit(4, 96, 12, "flat"), hit(41, 18, 5, "new")] },
      packages: { ...ok, windowDays: 7, complete: true, rows: [pkg("a", "npm", 2, "demo-left-pud", "demo-colorz", "demo-expres", "demo-reacct", "demo-lodahs"), pkg("b", "pip", 9, "demo-requets"), pkg("c", "npm", 30, "demo-wallet-helper")] },
      metasploit: { ...ok, cves: 1 }, exploitdb: { ...ok, cves: 1 }, nuclei: { ...ok, cves: 1 } },
    "exploit-index-metasploit.json": { [cve(0)]: { metasploit: ["exploit/demo/northgate"] } },
    "exploit-index-exploitdb.json": { [cve(4)]: { exploitDb: ["EDB-0 (demo)"] } },
    "exploit-index-nuclei.json": { [cve(0)]: { nucleiTemplate: ["demo/template.yaml"] } },
    "flaws.json": Object.fromEntries([flaw(6, 10), flaw(14, 22), flaw(5, 8), flaw(21, 34)].map((f) => [f.src + ":" + f.id, f])),
    "watch.json": { tiers: { 1: ["yourbrand"], 2: ["yourbank-"], 3: ["parcel-"] } },
  };
  await mkdir(DATA, { recursive: true });
  await Promise.all(Object.entries(files).map(([f, v]) => writeFile(path.join(DATA, f), JSON.stringify(v))));
  await writeFile(path.join(DATA, "gear.txt"), `gear | Home router | Ironleaf Router OS | 7.2 | hallway\ngear | Work laptop VPN | Tangent VPN | 3.1 | laptop\nchecked | ${cve(14)} | updated to 7.3 | hallway\n`);
}

const A = ["maple", "harbor", "bright", "copper", "summit", "river", "cedar", "lunar", "velvet", "north", "paper", "amber"];
const B = ["studio", "clinic", "tools", "bakery", "motors", "books", "legal", "garden", "travel", "music", "coffee", "design"];
const C = ["www", "mail", "shop", "app", "api", "portal", "vpn", "dev"];
export const domain = () => `${Math.random() < 0.6 ? C[Math.random() * 8 | 0] + "." : ""}${A[Math.random() * 12 | 0]}-${B[Math.random() * 12 | 0]}${Math.random() * 99 | 0}.example`;

/** Made-up certificates, so the bottom band moves. */
export function play() {
  setInterval(() => onDomains(Array.from({ length: 40 }, domain)), 100);
  setInterval(() => onDomains([`parcel-help${Math.random() * 999 | 0}.example`]), 15000);
  setInterval(() => onDomains([`yourbank-login${Math.random() * 999 | 0}.example`]), 40000);
}
