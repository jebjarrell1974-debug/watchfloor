// node --test
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";

const ROOT = path.join(import.meta.dirname, "..");
const home = await mkdtemp(path.join(os.tmpdir(), "watchfloor-"));
process.env.WATCHFLOOR_HOME = home;
await mkdir(path.join(home, "private"));
await writeFile(path.join(home, "config.json"), JSON.stringify({ contact: "test@example.com" }));
await writeFile(path.join(home, "private", "gear.txt"), "gear | Office router | Ironleaf Router OS | 7.2 | hall\n");
after(() => rm(home, { recursive: true, force: true }));

const { match } = await import("../certstream.mjs");
const { match: gearMatch, parseGear } = await import("../gear.mjs");
const { iodaRows, secRows } = await import("../extras.mjs");
const { c2Parse, csvRows, floods, malRows } = await import("../more.mjs");

test("a watch word has to sit against an edge of the name", () => {
  const hit = (d, t) => !!match(d, [{ t, tier: 1 }]);
  assert.equal(hit("overgreenhouse.example", "green"), false);
  assert.equal(hit("accountyourbank.example", "yourbank"), true);
  assert.equal(hit("yourbank-benefits.example", "yourbank"), true);
  assert.equal(hit("*.my.yourbank.example", "yourbank"), true);
});

test("gear matches by name, and says when it's only a mention", () => {
  const g = parseGear("gear | Router | Ironleaf Router OS\ngear | Too vague | server\nchecked | CVE-2099-1 | nonsense | x\nchecked | CVE-2099-10001 | updated | hall");
  assert.equal(g.gear.length, 1);
  assert.equal(g.refused.length, 2);
  const now = Date.parse("2099-01-30"), f = (o) => ({ src: "T", day: "2099-01-20", ...o });
  const r = gearMatch(g, [f({ id: "CVE-2099-10001", vendor: "Ironleaf", product: "Router OS" }),
    f({ id: "CVE-2099-10002", vendor: "Other", product: "Thing", desc: "A flaw when used with Ironleaf Router OS." }),
    f({ id: "CVE-2099-10003", vendor: "Iron", product: "Leafrouter" })], now);
  assert.deepEqual(r.recent.map((h) => [h.cve, h.checked?.proof]), [["CVE-2099-10001", "updated"]]);
  assert.deepEqual(r.mentioned.map((h) => h.cve), ["CVE-2099-10002"]);
});

test("only the filing item that means a real incident counts as confirmed", () => {
  const h = (items, adsh) => ({ _source: { items, adsh, ciks: ["0000012"], display_names: ["ACME CORP (ACM)"], file_date: "2099-01-01" } });
  const rows = secRows([{ hits: { hits: [h(["8.01"], "1-1"), h(["1.05"], "1-2"), h(["1.05"], "1-2")] } }]);
  assert.deepEqual(rows.map((r) => r.company), ["Acme Corp"]);
});

test("many countries dropping at once is read as a broken feed", () => {
  const now = 1e9, e = (cc, start) => ({ location: "country/" + cc, location_name: cc, datasource: "bgp", start, duration: 3600, score: 9000 });
  const many = ["AA", "BB", "CC", "DD", "EE", "FF", "GG", "HH"].map((c) => e(c, now - 9000));
  const r = iodaRows([...many, e("IS", now - 3600)], now);
  assert.equal(r.faults, 8);
  assert.deepEqual(r.rows.map((x) => [x.cc, x.cause]), [["IS", "unknown"]]);
});

test("feed parsing", () => {
  assert.deepEqual(c2Parse("#ip,port,ioc\n192.0.2.1,443,Possible DemoBot IP\n999.1.1.1,1,x\n"), [{ ip: "192.0.2.1", tool: "DemoBot" }]);
  assert.deepEqual(csvRows('a,"b, ""c"""\r\nd,e'), [["a", 'b, "c"'], ["d", "e"]]);
  const mal = malRows([{ ghsa_id: "g", type: "malware", published_at: "2099-01-01T05:10:00Z", html_url: "u", vulnerabilities: [{ package: { name: "p", ecosystem: "npm" } }] }, { type: "malware", withdrawn_at: "x" }]);
  assert.equal(floods(mal)[0].count, 1);
});

test("a full sweep: saves the picture, keeps the last good copy, and leaves private things out", async () => {
  const real = globalThis.fetch, asked = [];
  let down = false;
  const kev = { catalogVersion: "t", vulnerabilities: [{ cveID: "CVE-2099-10009", vendorProject: "Ironleaf", product: "Router OS", vulnerabilityName: "Ironleaf flaw",
    dateAdded: new Date().toISOString().slice(0, 10), dueDate: "2099-01-01", shortDescription: "d", requiredAction: "a", knownRansomwareCampaignUse: "Known" }] };
  globalThis.fetch = async (url, o) => {
    url = String(url); asked.push([url, o?.headers?.["User-Agent"]]);
    const j = (x) => new Response(JSON.stringify(x));
    if (url.includes("known_exploited")) return down ? new Response("", { status: 404 }) : j(kev);
    if (url.includes("epss")) return j({ data: [{ cve: "CVE-2099-10009", epss: "0.5", percentile: "0.9" }] });
    if (url.includes("recentvictims")) return j([{ victim: "Demo Co", group: "g", country: "us", claim_url: "http://leak.example/x", discovered: new Date().toISOString() }]);
    if (url.includes("krebs")) return new Response(`<rss><item><title>Hi &lt;b&gt;</title><link>https://a.example/1</link></item><item><title>bad</title><link>javascript:alert(1)</link></item></rss>`);
    return new Response("", { status: 404 });
  };
  try {
    const { collect } = await import("../collect.mjs");
    const s = await collect();
    assert.equal(s.kev.recent[0].epss, 0.5);
    assert.deepEqual(s.wire.rows.map((r) => r.url), ["https://a.example/1"]);
    assert.equal(s.ransom.rows[0].country, "US");
    assert.ok(asked.every(([, ua]) => ua === "Watchfloor/1.0 (test@example.com)"));
    down = true;
    const again = await collect();
    assert.equal(again.sources.find((x) => x.id === "kev").stale, true);
    assert.equal(again.kev.recent[0].cve, "CVE-2099-10009");
    const saved = await readFile(path.join(home, "data", "state.json"), "utf8");
    assert.ok(!saved.includes("leak.example"), "leak site links must not be kept");
    assert.ok(!saved.includes("Office router"), "the gear list must not reach the shared picture");
    assert.ok((await readFile(path.join(home, "data", "WATCHFLOOR.md"), "utf8")).includes("CVE-2099-10009"));
    const { hits } = await import("../gear.mjs");
    assert.equal((await hits()).recent[0].gear, "Office router");
  } finally { globalThis.fetch = real; }
});

const PORT = 7000 + Math.floor(Math.random() * 900);
let server;
before(async () => {
  server = spawn(process.execPath, [path.join(ROOT, "server.mjs"), "--demo"], { env: { ...process.env, WATCHFLOOR_PORT: PORT }, stdio: ["ignore", "pipe", "inherit"] });
  await new Promise((ok, no) => { server.stdout.once("data", ok); server.once("exit", no); });
});
after(() => server.kill());
const ask = (p, { method = "GET", headers = {}, body } = {}) => new Promise((ok, no) => {
  const r = http.request({ host: "127.0.0.1", port: PORT, path: p, method, headers }, (res) => { let s = ""; res.on("data", (d) => s += d); res.on("end", () => ok({ code: res.statusCode, text: s })); });
  r.on("error", no); r.end(body);
});

test("the demo runs and everything in it is made up", async () => {
  for (const p of ["/", "/attackmap.html", "/vendor/d3.min.js", "/api/state", "/api/extras", "/api/live", "/api/converge", "/api/geo", "/api/hits"]) assert.equal((await ask(p)).code, 200, p);
  const state = (await ask("/api/state")).text;
  assert.ok(JSON.parse(state).converging.length > 0);
  assert.deepEqual([...new Set(state.match(/https?:\/\/[^/"]+/g))], ["https://example.com"]);
  assert.ok([...state.matchAll(/CVE-(\d{4})/g)].every((m) => m[1] === "2099"));
});

test("private answers and buttons are refused to other sites", async () => {
  const json = { "Content-Type": "application/json" }, off = JSON.stringify({ name: "hits", on: true });
  assert.equal((await ask("/api/hits", { headers: { Host: "evil.example" } })).code, 403);
  assert.equal((await ask("/api/switch", { method: "POST", headers: { ...json, Origin: "https://evil.example" }, body: off })).code, 403);
  assert.equal((await ask("/api/refresh", { method: "POST", headers: { Origin: "https://evil.example" } })).code, 403);
  assert.equal((await ask("/api/switch", { method: "POST", headers: json, body: off })).code, 200);
  assert.equal((await ask("/api/switch", { method: "POST", headers: json, body: '{"name":"nope","on":true}' })).code, 400);
  for (const p of ["/../settings.mjs", "/..%2fsettings.mjs", "/%2e%2e/settings.mjs", "/..\\settings.mjs"]) assert.equal((await ask(p)).code, 404, p);
});

test("text from a feed never lands in inline script, and links must be web addresses", async () => {
  for (const f of await readdir(path.join(ROOT, "public"))) if (f.endsWith(".html")) {
    const s = await readFile(path.join(ROOT, "public", f), "utf8");
    assert.ok(!/on\w+="[^"]*\$\{/.test(s), f);
    assert.ok(!/href="\$\{esc/.test(s), f);
    assert.ok(!/(<link|<script|<img|<iframe)[^>]*(src|href)="https?:|@import|url\(["']?https?:/.test(s), f + " loads something from another site");
  }
});
