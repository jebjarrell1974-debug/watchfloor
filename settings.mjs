// Reads config.json, if there is one, and works out where files go.
import { readFileSync } from "node:fs";
import path from "node:path";

// Where config.json, data and private live. Normally this folder.
const ROOT = process.env.WATCHFLOOR_HOME || import.meta.dirname;
export const DEMO = process.argv.includes("--demo") || process.env.WATCHFLOOR_DEMO === "1";

let c = {};
if (!DEMO) {
  try { c = JSON.parse(readFileSync(path.join(ROOT, "config.json"), "utf8")); }
  catch (e) { if (e.code !== "ENOENT") { console.error("config.json can't be read:", e.message); process.exit(1); } }
}

export const DATA = path.join(ROOT, DEMO ? "demo-data" : "data");
export const PRIVATE = path.join(ROOT, DEMO ? "demo-data" : "private");
export const PORT = Number(process.env.WATCHFLOOR_PORT || c.port || 7788);
export const HOST = String(c.host || "127.0.0.1");
// Ransomware.live keeps its answers for 30 minutes, so asking more often gains nothing.
export const MINUTES = Math.max(30, Number(c.minutes) || 30);
export const CONTACT = String(c.contact || "").replace(/[^\x20-\x7e]/g, "").trim();
export const AGENT = "Watchfloor/1.0" + (CONTACT ? ` (${CONTACT})` : "");
export const CERTSTREAM = /^wss?:\/\//.test(c.certstream || "") ? c.certstream : "";
export const SKIP = Array.isArray(c.skip) ? c.skip : [];
