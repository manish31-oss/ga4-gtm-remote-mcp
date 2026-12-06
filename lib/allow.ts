import type { IncomingMessage, ServerResponse } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { hostOk } from "./guard.js";
import { audit, googleCfg, googleRevoke, mask, open, seal } from "./google.js";
import { delKey, getKey, scanKeys, setKey } from "./store.js";

type Cfg = NonNullable<ReturnType<typeof googleCfg>>;
const GONE_TTL = 90 * 86400 + 300; // = FAMILY_MAX_AGE + 300, the credential's own TTL (oauth.ts)

/** FR1.3 / FR2.2 / FR3.1. Returns false if another request already holds the claim for this connection. Throws on a store failure. */
export async function removeAccess(cfg: Cfg, a: { gk: string; rt: string; email: string; trigger: "tool_call" | "refresh" | "sweep"; fid?: string }): Promise<boolean> {
  if (!cfg.allow.size) return false;                       // FR3.2 belt and braces: an empty list never revokes or deletes, whoever the caller is
  if (!(await setKey(`rm:${a.gk}`, "1", 60, true))) return false;
  let g = "ok";
  try { await googleRevoke(a.rt); } catch { g = "failed"; }                                  // (a) best effort; the error text is never logged
  await setKey(`gone:${a.gk}`, seal(cfg.key, `gone:${a.gk}`, { email: a.email }), GONE_TTL); // tombstone first: a crash never leaves "deleted without tombstone"
  if (a.fid) await delKey(`fam:${a.fid}`);                                                    // (c) before (b): a failure here leaves the credential, so a repeat redoes the whole removal
  await delKey(`gcred:${a.gk}`);                                                              // (b)
  audit("ACCESS_REMOVED", { reason: "not_on_allow_list", trigger: a.trigger, connection: a.gk, email: mask(a.email), google_revoke: g }); // (d)
  return true;
}

/** One read of a connection's stored credential. `found` = a blob exists; rt and email are set only when it decrypts and has both as strings. */
export async function readCred(cfg: Cfg, gk: string): Promise<{ found: boolean; rt?: string; email?: string }> {
  const blob = gk ? await getKey(`gcred:${gk}`) : null;
  const v = blob ? open(cfg.key, `gcred:${gk}`, blob) : null;
  return typeof v?.rt === "string" && typeof v.email === "string" ? { found: true, rt: v.rt, email: v.email } : { found: !!blob };
}

/** The email of a connection removed earlier (tombstone), or null. */
export async function goneEmail(cfg: Cfg, gk: unknown): Promise<string | null> {
  if (typeof gk !== "string" || !gk) return null;
  const b = await getKey(`gone:${gk}`);
  const v = b ? open(cfg.key, `gone:${gk}`, b) : null;
  return typeof v?.email === "string" ? v.email : null;
}

/** FR2.1 to FR2.6. Never decrypts or deletes anything when the allow-list is empty or the config is invalid. */
export async function sweep() {
  const cfg = googleCfg();
  if (!cfg || !cfg.allow.size) { audit("ALLOWLIST_SWEEP", { skipped: "allow_list_empty" }); return { skipped: "allow_list_empty", failed: 0 }; }
  let checked = 0, revoked = 0, failed = 0, unreadable = 0, keys: string[] = [];
  try { keys = await scanKeys("gcred:"); } catch (e) { failed++; console.error("sweep: scan failed:", (e as Error).message); }
  for (const k of keys) {
    try {
      const gk = k.slice("gcred:".length), c = await readCred(cfg, gk);
      if (!c.found) continue;                               // expired between SCAN and GET
      checked++;
      if (!c.rt) { unreadable++; continue; }
      if (cfg.allow.has(c.email!.toLowerCase())) continue;
      if (await removeAccess(cfg, { gk, rt: c.rt, email: c.email!, trigger: "sweep" })) revoked++;
    } catch (e) { failed++; console.error("sweep: connection failed:", (e as Error).message); }
  }
  const r = { checked, revoked, failed, unreadable };
  audit("ALLOWLIST_SWEEP", r);                              // env comes from audit(); no emails (FR2.5)
  return r;
}

/** GET /api/sweep, called by Vercel Cron: host check, then Bearer CRON_SECRET in constant time. An unset or short secret is always 401. */
export async function sweepHandle(req: IncomingMessage, res: ServerResponse) {
  const out = (code: number, b: object) => res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify(b));
  if (!hostOk(req.headers.host)) return out(403, { error: "host_not_allowed" });
  const s = process.env.CRON_SECRET ?? "", m = /^Bearer (\S+)$/.exec(req.headers.authorization ?? "");
  const x = Buffer.from(m?.[1] ?? ""), y = Buffer.from(s);
  if (s.length < 16 || x.length !== y.length || !timingSafeEqual(x, y)) return out(401, { error: "unauthorized" });
  if (req.method !== "GET") return out(405, { error: "method_not_allowed" });
  const r = await sweep();
  return out(r.failed ? 500 : 200, r);
}
