import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { collect } from "./collect.mjs";
import { startCertStream, live, subscribe, isFresh } from "./certstream.mjs";
import { extras, refreshExtras, switches, setSwitch } from "./extras.mjs";
import { hits } from "./gear.mjs";
import { publicFields, refreshMore, tagsFor } from "./more.mjs";
import { DATA, DEMO, HOST, MINUTES, PORT } from "./settings.mjs";

const ROOT = import.meta.dirname, PUBLIC = path.join(ROOT, "public") + path.sep;
const EVERY = MINUTES * 60000;
const STATE = path.join(DATA, "state.json");

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml" };

// The gear matches are your own kit list in another shape, so they go only to this
// computer and your Tailscale network, even if you open the port to your LAN. The
// Host check stops a web page elsewhere from reading them through a rebound name.
function trusted(req) {
  const plain = (a) => String(a || "").replace(/^::ffff:/i, "").toLowerCase();
  const from = plain(req.socket.remoteAddress);
  const v4 = from.split(".").map(Number);
  const near = from === "127.0.0.1" || from === "::1" || from === plain(req.socket.localAddress) ||
    (v4.length === 4 && v4[0] === 100 && v4[1] >= 64 && v4[1] <= 127) || from.startsWith("fd7a:115c:a1e0:");
  let host = "";
  try { host = new URL("http://" + req.headers.host).hostname; } catch {}
  const known = /^[a-z0-9-]+$/i.test(host) || /^[\d.]+$/.test(host) || host.startsWith("[") || /\.ts\.net$/i.test(host);
  return near && known;
}
// A web page on another site can send a POST here. Its Origin gives it away.
function sameSite(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch { return false; }
}
async function body(req, max = 1000) {
  let s = "";
  for await (const c of req) { s += c; if (s.length > max) throw new Error("too big"); }
  return s;
}

if (DEMO) await (await import("./demo.mjs")).prepare();

let sweeping = false;
async function sweep(reason) {
  if (DEMO) return { ok: true, demo: true };
  if (sweeping) return { skipped: true };
  sweeping = true;
  const t = Date.now();
  try {
    const s = await collect();
    const bad = s.sources.filter((x) => !x.ok);
    console.log(`[${new Date().toISOString()}] sweep(${reason}) ${Date.now() - t}ms ok=${s.sources.length - bad.length}/${s.sources.length}` +
      (bad.length ? " FAILED=" + bad.map((b) => b.id).join(",") : ""));
    return { ok: true };
  } catch (e) {
    console.error(`[${new Date().toISOString()}] sweep(${reason}) FAILED`, e.message);
    return { ok: false, error: e.message };
  } finally { sweeping = false; }
}

async function send(res, code, body, type) {
  res.writeHead(code, { "Content-Type": type || "text/plain; charset=utf-8", "Cache-Control": "no-store" });
  res.end(body);
}

createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname === "/api/state") return send(res, 200, await readFile(STATE), TYPES[".json"]);
    if (url.pathname === "/api/live") return send(res, 200, JSON.stringify({
      connected: live.connected, since: live.since, domains: live.domains, certs: live.certs,
      rate: live.rate, hits: live.hits, hitCount: live.hitCount,
      byTier: live.byTier, crisis: live.crisis, crisisAt: live.crisisAt,
      termCount: live.terms.length, error: live.error,
      lastAt: live.lastAt, attempts: live.attempts, fresh: isFresh(),
    }), TYPES[".json"]);
    if (url.pathname === "/api/converge" || url.pathname === "/api/dossier") {
      const st = JSON.parse(await readFile(STATE, "utf8"));
      const m = await import("./converge.mjs");
      if (url.pathname === "/api/converge") return send(res, 200, JSON.stringify(m.rank(st)), TYPES[".json"]);
      const kind = url.searchParams.get("kind"), key = url.searchParams.get("key");
      if (!kind || !key) return send(res, 400, '{"error":"kind and key required"}', TYPES[".json"]);
      return send(res, 200, JSON.stringify(m.dossier(st, kind, key)), TYPES[".json"]);
    }
    if (url.pathname === "/api/stream") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store",
        Connection: "keep-alive", "X-Accel-Buffering": "no" });
      res.write(`retry: 3000\n\n`);
      let open = true;
      const send = (type, data) => {
        if (!open) return;
        try { res.write(`event: ${type}\ndata: ${JSON.stringify(data)}\n\n`); } catch { open = false; }
      };
      const off = subscribe(send);
      const ka = setInterval(() => send("ping", Date.now()), 20000);
      const close = () => { open = false; clearInterval(ka); off(); };
      req.on("close", close); req.on("error", close); res.on("error", close);
      return;
    }
    if (url.pathname === "/api/geo") {
      const [geo, iso] = await Promise.all([
        readFile(path.join(ROOT, "map/countries-110m.json"), "utf8"),
        readFile(path.join(ROOT, "map/iso.json"), "utf8"),
      ]);
      return send(res, 200, `{"topology":${geo},"iso":${iso}}`, TYPES[".json"]);
    }
    if (url.pathname === "/api/extras") {
      const [x, sw] = await Promise.all([extras(), switches()]);
      let more = {};
      try { more = await publicFields(JSON.parse(await readFile(STATE, "utf8"))); } catch (e) { console.error("[more]", e.message); }
      return send(res, 200, JSON.stringify({ ...more, switches: sw, canSwitch: trusted(req),
        sec: sw.proof ? x.sec || null : null, ioda: sw.outages ? x.ioda || null : null }), TYPES[".json"]);
    }
    if (url.pathname === "/api/hits") {
      if (!trusted(req)) return send(res, 403, '{"error":"private"}', TYPES[".json"]);
      if (!(await switches()).hits) return send(res, 200, '{"off":true}', TYPES[".json"]);
      try {
        const h = await hits();
        // Tags for gear hits stay in this private answer. They are never put in state.
        if ((await switches()).exploits) try { h.tags = await tagsFor([...h.recent, ...h.older, ...h.mentioned].map((r) => r.cve)); } catch {}
        return send(res, 200, JSON.stringify(h), TYPES[".json"]);
      }
      catch (e) { console.error("[gear]", e.message); return send(res, 500, '{"error":"gear list unreadable"}', TYPES[".json"]); }
    }
    if (url.pathname === "/api/switch" && req.method === "POST") {
      if (!trusted(req) || !sameSite(req)) return send(res, 403, '{"error":"private"}', TYPES[".json"]);
      if (!/^application\/json/i.test(req.headers["content-type"] || "")) return send(res, 415, '{"error":"json only"}', TYPES[".json"]);
      let sw;
      try { const b = JSON.parse(await body(req)); sw = await setSwitch(b.name, b.on); }
      catch { return send(res, 400, '{"error":"bad switch"}', TYPES[".json"]); }
      if (!DEMO) await Promise.all([refreshExtras(), refreshMore()]);
      return send(res, 200, JSON.stringify(sw), TYPES[".json"]);
    }
    if (url.pathname === "/api/refresh" && req.method === "POST") {
      if (!trusted(req) || !sameSite(req)) return send(res, 403, '{"error":"private"}', TYPES[".json"]);
      const r = await sweep("manual");
      return send(res, 200, JSON.stringify(r), TYPES[".json"]);
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.replace(/^\/+/, "");
    const file = path.join(PUBLIC, rel);
    if (!file.startsWith(PUBLIC)) return send(res, 403, "forbidden");
    await stat(file);
    return send(res, 200, await readFile(file), TYPES[path.extname(file)] || "application/octet-stream");
  } catch {
    return send(res, 404, "not found");
  }
}).listen(PORT, HOST, async () => {
  console.log(`Watchfloor is at http://localhost:${PORT}` + (DEMO ? "  (demo, made-up data)" : `  sweeping every ${MINUTES} minutes`));
  await startCertStream();
  if (DEMO) return (await import("./demo.mjs")).play();
  sweep("boot");
  setInterval(() => sweep("timer"), EVERY);
  refreshExtras();
  setInterval(refreshExtras, EVERY);
});
