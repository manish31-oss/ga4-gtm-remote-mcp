// Self-check for lib/allow.ts (allow-list enforcement). Run: npx tsx scripts/check-allow.mts
// Upstash and Google are local stubs. The store env is set BEFORE the dynamic import because lib/store.ts reads it at load.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

const ok = (n: string) => console.log("PASS  " + n);
const body = async (req: AsyncIterable<Buffer>) => { let s = ""; for await (const c of req) s += c; return s; };

// ---- stub Upstash (REST): SET [EX] [NX], GET, DEL, SCAN MATCH prefix*, with failure flags ----
const R = new Map<string, string>();
let failDel = "", failScan = false;
const up = createServer(async (req, res) => {
  const [op, ...a] = JSON.parse(await body(req)) as any[];
  const send = (c: number, o: object) => res.writeHead(c, { "content-type": "application/json" }).end(JSON.stringify(o));
  if (op === "SET") { if (a.includes("NX") && R.has(a[0])) return send(200, { result: null }); R.set(a[0], String(a[1])); return send(200, { result: "OK" }); }
  if (op === "GET") return send(200, { result: R.get(a[0]) ?? null });
  if (op === "DEL") { if (failDel && String(a[0]).includes(failDel)) return send(500, { error: "boom" }); return send(200, { result: R.delete(a[0]) ? 1 : 0 }); }
  if (op === "SCAN") { if (failScan) return send(500, { error: "boom" }); const p = String(a[2]).slice(0, -1); return send(200, { result: ["0", [...R.keys()].filter((k) => k.startsWith(p))] }); }
  send(200, { error: "unsupported " + op });
});
// ---- stub Google revoke ----
const revoked: string[] = []; let revokeStatus = 200;
const gg = createServer(async (req, res) => { revoked.push(new URLSearchParams(await body(req)).get("token") ?? ""); res.writeHead(revokeStatus).end("{}"); });
await Promise.all([up, gg].map((s) => new Promise<void>((r) => s.listen(0, "127.0.0.1", r))));
const KEY = randomBytes(32).toString("base64");
Object.assign(process.env, {
  UPSTASH_REDIS_REST_URL: `http://127.0.0.1:${(up.address() as AddressInfo).port}`, UPSTASH_REDIS_REST_TOKEN: "x",
  GOOGLE_REVOKE_URL: `http://127.0.0.1:${(gg.address() as AddressInfo).port}`, GOOGLE_CLIENT_ID: "123-abc.apps.googleusercontent.com", GOOGLE_CLIENT_SECRET: "s",
  TOKEN_ENC_KEY: KEY, ALLOWED_GOOGLE_EMAILS: "a@x.io,b@x.io",
});
delete process.env.VERCEL; delete process.env.VERCEL_ENV;
const { removeAccess, goneEmail, sweep, sweepHandle } = await import("../lib/allow.js");
const { googleCfg, seal } = await import("../lib/google.js");
const { getKey, setKey, P } = await import("../lib/store.js");
assert.equal(P, "dev:");
const cfg = googleCfg()!;

// ---- capture audit lines ----
const lines: any[] = []; const log = console.log;
console.log = (...x: any[]) => { const s = String(x[0]); if (s.startsWith("{\"audit\"")) lines.push(JSON.parse(s)); else log(...x); };
const audits = (a: string) => lines.filter((l) => l.audit === a);
const seed = async (gk: string, email: string, rt: string) => { await setKey(`gcred:${gk}`, seal(cfg.key, `gcred:${gk}`, { rt, sub: "1", email, sc: "read", ts: 1 }), 3600); await setKey(`fam:F-${gk}`, "j", 3600); };

// removal, per-call shape (FR1.3, FR3.1, AC-2, AC-9)
await seed("g1", "c@x.io", "RT-ONE");
assert.equal(await removeAccess(cfg, { gk: "g1", rt: "RT-ONE", email: "c@x.io", trigger: "tool_call", fid: "F-g1" }), true);
assert.deepEqual(revoked, ["RT-ONE"]);
assert.equal(await getKey("gcred:g1"), null); assert.equal(await getKey("fam:F-g1"), null);
assert.equal(await goneEmail(cfg, "g1"), "c@x.io");
assert.ok(!(await getKey("gone:g1"))!.includes("c@x.io") && !Buffer.from((await getKey("gone:g1"))!, "base64url").toString().includes("c@x.io"));
assert.equal(audits("ACCESS_REMOVED").length, 1);
const l = audits("ACCESS_REMOVED")[0];
assert.deepEqual([l.reason, l.trigger, l.connection, l.email, l.google_revoke], ["not_on_allow_list", "tool_call", "g1", "c***@x.io", "ok"]);
assert.ok(!JSON.stringify(l).includes("RT-ONE") && !JSON.stringify(l).includes("c@x.io"));
ok("removal: revoke once, credential + family gone, sealed tombstone, one masked ACCESS_REMOVED (FR1.3, FR3.1, AC-2, AC-9)");
assert.equal(await goneEmail(cfg, "nope"), null); assert.equal(await goneEmail(cfg, undefined), null); ok("goneEmail: unknown or bad gk -> null");

// revoke failure still deletes (AC-10)
revokeStatus = 400; await seed("g2", "c@x.io", "RT-TWO");
assert.equal(await removeAccess(cfg, { gk: "g2", rt: "RT-TWO", email: "c@x.io", trigger: "refresh", fid: "F-g2" }), true);
revokeStatus = 200;
assert.equal(await getKey("gcred:g2"), null); assert.equal(await getKey("fam:F-g2"), null);
assert.equal(audits("ACCESS_REMOVED")[1].google_revoke, "failed"); ok("revoke failure: still deleted, google_revoke failed (AC-10)");

// concurrency: one revoke, one line (AC-9)
await seed("g3", "c@x.io", "RT-THREE"); const before = revoked.length, n = audits("ACCESS_REMOVED").length;
const r = await Promise.all([1, 2].map(() => removeAccess(cfg, { gk: "g3", rt: "RT-THREE", email: "c@x.io", trigger: "tool_call", fid: "F-g3" })));
assert.deepEqual(r.slice().sort(), [false, true]); assert.equal(revoked.length, before + 1); assert.equal(audits("ACCESS_REMOVED").length, n + 1);
ok("concurrency: one winner, one revoke, one audit line (AC-9)");

// partial failure (FR2.6): DEL of the credential fails -> rejects, credential AND tombstone present; claim cleared -> repeat completes
await seed("g4", "c@x.io", "RT-FOUR"); failDel = "gcred:g4";
await assert.rejects(removeAccess(cfg, { gk: "g4", rt: "RT-FOUR", email: "c@x.io", trigger: "sweep" }));
assert.ok(await getKey("gcred:g4")); assert.equal(await goneEmail(cfg, "g4"), "c@x.io");
failDel = ""; R.delete("dev:rm:g4");
assert.equal(await removeAccess(cfg, { gk: "g4", rt: "RT-FOUR", email: "c@x.io", trigger: "sweep" }), true);
assert.equal(await getKey("gcred:g4"), null); ok("partial failure: both present after the failure; the repeat completes (FR2.6)");

async function run(h: Record<string, string>, method: string, secret: string) {
  process.env.CRON_SECRET = secret;
  let code = 0, text = "";
  const res: any = { writeHead: (c: number) => { code = c; return res; }, end: (b: string) => { text = b; } };
  await sweepHandle({ headers: h, method } as any, res);
  return { code, body: text };
}

// family DEL fails (review 1): the credential must still be there so a later request retries; the repeat then completes with one audit line
await seed("g5", "c@x.io", "RT-FIVE"); failDel = "fam:F-g5"; const nA = audits("ACCESS_REMOVED").length;
await assert.rejects(removeAccess(cfg, { gk: "g5", rt: "RT-FIVE", email: "c@x.io", trigger: "tool_call", fid: "F-g5" }));
assert.ok(await getKey("gcred:g5")); assert.equal(audits("ACCESS_REMOVED").length, nA);
failDel = ""; R.delete("dev:rm:g5");
assert.equal(await removeAccess(cfg, { gk: "g5", rt: "RT-FIVE", email: "c@x.io", trigger: "tool_call", fid: "F-g5" }), true);
assert.equal(await getKey("gcred:g5"), null); assert.equal(await getKey("fam:F-g5"), null); assert.equal(audits("ACCESS_REMOVED").length, nA + 1);
ok("family DEL fails: credential kept, no audit line; the repeat completes with one line");

// empty list inside removeAccess: never revokes or deletes (FR3.2)
await seed("g6", "c@x.io", "RT-SIX"); const nR = revoked.length; process.env.ALLOWED_GOOGLE_EMAILS = "";
assert.equal(await removeAccess(googleCfg()!, { gk: "g6", rt: "RT-SIX", email: "c@x.io", trigger: "sweep" }), false);
process.env.ALLOWED_GOOGLE_EMAILS = "a@x.io,b@x.io";
assert.equal(revoked.length, nR); assert.ok(await getKey("gcred:g6")); R.delete("dev:gcred:g6"); R.delete("dev:fam:F-g6");
ok("removeAccess with an empty list: returns false, nothing revoked or deleted (FR3.2)");

// ---- sweep (FR2.x) ----
const present = (gk: string) => R.has(`dev:gcred:${gk}`);
const mk = async (gk: string, email: string) => { await seed(gk, email, "RT-" + gk); };
await mk("s1", "a@x.io"); await mk("s2", "B@x.io"); await mk("s3", "c@x.io"); await mk("s4", "d@x.io");
let n0 = revoked.length; lines.length = 0;
let r1: any = await sweep();
assert.deepEqual([r1.checked, r1.revoked, r1.failed, r1.unreadable], [4, 2, 0, 0]);
assert.ok(present("s1") && present("s2") && !present("s3") && !present("s4"));
assert.deepEqual(revoked.slice(n0).sort(), ["RT-s3", "RT-s4"]);
assert.equal(audits("ALLOWLIST_SWEEP").length, 1); assert.ok(!JSON.stringify(audits("ALLOWLIST_SWEEP")[0]).includes("@"));
assert.equal(audits("ACCESS_REMOVED").length, 2); assert.ok(audits("ACCESS_REMOVED").every((l) => l.trigger === "sweep"));
assert.equal(await goneEmail(cfg, "s3"), "c@x.io");
ok("sweep: removes only non-allowed credentials (case-insensitive match), one summary line without emails (FR2.2, FR2.5, AC-4, AC-5)");
n0 = revoked.length; lines.length = 0;
r1 = await sweep();
assert.deepEqual([r1.checked, r1.revoked, r1.failed], [2, 0, 0]); assert.equal(revoked.length, n0); assert.equal(audits("ACCESS_REMOVED").length, 0);
ok("sweep twice: the second run does nothing (FR2.6, AC-12)");

// empty list or invalid config: nothing decrypted, revoked or deleted (FR3.2, AC-7)
await mk("s5", "c@x.io"); n0 = revoked.length; lines.length = 0;
process.env.ALLOWED_GOOGLE_EMAILS = "";
let sk: any = await sweep();
assert.equal(sk.skipped, "allow_list_empty"); assert.ok(present("s5")); assert.equal(revoked.length, n0);
assert.equal(audits("ALLOWLIST_SWEEP")[0].skipped, "allow_list_empty");
const keep = process.env.TOKEN_ENC_KEY; process.env.ALLOWED_GOOGLE_EMAILS = "a@x.io"; process.env.TOKEN_ENC_KEY = "";
sk = await sweep(); assert.equal(sk.skipped, "allow_list_empty"); assert.ok(present("s5")); assert.equal(revoked.length, n0);
process.env.TOKEN_ENC_KEY = keep!; process.env.ALLOWED_GOOGLE_EMAILS = "a@x.io,b@x.io";
ok("empty list and invalid config: skipped, nothing revoked or deleted (FR3.2, AC-7)");

// unreadable blob (other key) is counted, kept, not failed
R.set("dev:gcred:s6", seal(randomBytes(32), "gcred:s6", { rt: "x", email: "c@x.io" }));
lines.length = 0; r1 = await sweep();
assert.equal(r1.unreadable, 1); assert.equal(r1.failed, 0); assert.ok(present("s6")); assert.equal(r1.revoked, 1); // s5 removed now
R.delete("dev:gcred:s6");
ok("unreadable credential: counted, kept, not a failure");

// claim held: not counted, no failure, no revoke, no audit line
await mk("s7", "c@x.io"); await setKey("rm:s7", "1", 60); n0 = revoked.length; lines.length = 0;
r1 = await sweep();
assert.equal(r1.revoked, 0); assert.equal(r1.failed, 0); assert.equal(revoked.length, n0); assert.equal(audits("ACCESS_REMOVED").length, 0); assert.ok(present("s7"));
R.delete("dev:rm:s7");
ok("claim held: the connection is skipped quietly (D3)");

// scan failure: counted, one summary line, handler answers 500 (FR2.6)
failScan = true; lines.length = 0;
const bad = await run({ host: "localhost", authorization: "Bearer " + "s".repeat(20) }, "GET", "s".repeat(20));
failScan = false;
assert.equal(bad.code, 500); assert.equal(JSON.parse(bad.body).failed, 1); assert.equal(audits("ALLOWLIST_SWEEP").length, 1);
ok("scan failure: failed 1, one summary line, HTTP 500");

// cron auth (FR2.4, AC-8): every rejection leaves the store untouched
await mk("s8", "c@x.io"); n0 = revoked.length; const snap = JSON.stringify([...R]);
const S = "x".repeat(20);
for (const [name, h, secret] of [
  ["no header", { host: "localhost" }, S], ["wrong secret", { host: "localhost", authorization: "Bearer " + "y".repeat(20) }, S],
  ["secret unset", { host: "localhost", authorization: "Bearer " }, ""], ["secret unset, any token", { host: "localhost", authorization: "Bearer abc" }, ""],
  ["short secret that matches", { host: "localhost", authorization: "Bearer short" }, "short"], ["not Bearer", { host: "localhost", authorization: S }, S],
] as const) {
  const x = await run(h as any, "GET", secret); assert.equal(x.code, 401, name);
}
assert.equal(JSON.stringify([...R]), snap); assert.equal(revoked.length, n0);
assert.equal((await run({ host: "evil.example.com", authorization: "Bearer " + S }, "GET", S)).code, 403);
assert.equal((await run({ host: "localhost", authorization: "Bearer " + S }, "POST", S)).code, 405); assert.ok(present("s8"));
const good = await run({ host: "localhost", authorization: "Bearer " + S }, "GET", S);
assert.equal(good.code, 200); assert.equal(JSON.parse(good.body).revoked, 2); assert.ok(!present("s8") && !present("s7")); // s7 (claim released above) and s8
ok("cron auth: 401 for no/wrong/unset/short/non-Bearer secret with the store unchanged; 403 bad host; 405 POST; 200 with the secret (FR2.4, AC-8)");

// scanKeys only returns credentials (not gone:/rm: keys)
const { scanKeys } = await import("../lib/store.js");
assert.ok((await scanKeys("gcred:")).every((k) => k.startsWith("gcred:")));
ok("scanKeys: prefix only");

up.close(); gg.close();
console.log("all checks passed");
