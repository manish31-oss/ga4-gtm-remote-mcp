// Developer self-check for Google sign-in (QA sign-off is separate). Run: npm run smoke
// Starts its own dev servers (lib/dev.ts) wired to an in-process mock Google (token + revoke) and mock Upstash REST,
// through the LLD D11 overrides. Tool calls still reach real Google with a fake client, so they need network.
import { createHash, createHmac, randomBytes } from "node:crypto";
import { createServer, request as httpRequest, type IncomingMessage } from "node:http";
import { spawn, type ChildProcess } from "node:child_process";
import type { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { SCOPE_SETS, removedMsg, seal, unavailableMsg } from "../lib/google.js";

let bad = 0;
const check = (n: string, pass: boolean, d = "") => { if (!pass) bad++; console.log(`${pass ? "PASS" : "FAIL"}  ${n}${d ? "  | " + d.slice(0, 160).replace(/\s+/g, " ") : ""}`); };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const read = async (req: IncomingMessage) => { let s = ""; for await (const c of req) s += c; return s; };

// ---------- mock Upstash (REST) ----------
const R = new Map<string, { v: string; exp: number }>();
let outage: "none" | "gcred" | "all" = "none";
let failDelGcred = false; // partial-failure injection: DEL of a credential fails
const rget = (k: string) => { const e = R.get(k); if (e && e.exp > Date.now()) return e; R.delete(k); return undefined; };
function redis(cmd: any[]): unknown {
  const [op, ...a] = cmd;
  if (outage === "all" || (outage === "gcred" && op === "SET" && String(a[0]).includes(":gcred:"))) throw new Error("outage");
  if (failDelGcred && op === "DEL" && String(a[0]).includes(":gcred:")) throw new Error("injected");
  const now = Date.now();
  if (op === "SET") { const [k, v, , ttl, nx] = a; if (nx && rget(k)) return null; R.set(k, { v: String(v), exp: now + Number(ttl) * 1000 }); return "OK"; }
  if (op === "GET") return rget(a[0])?.v ?? null;
  if (op === "SCAN") { // pages of 2 so the cursor loop in scanKeys is exercised; only `prefix*` patterns
    const ks = [...R.keys()].filter((k) => k.startsWith(String(a[2]).slice(0, -1)) && rget(k)).sort(), i = Number(a[0]);
    return [i + 2 >= ks.length ? "0" : String(i + 2), ks.slice(i, i + 2)];
  }
  if (op === "DEL") return R.delete(a[0]) ? 1 : 0;
  if (op === "EVAL") {
    const [script, , k, ...args] = a, e = rget(k);
    if (/INCR/.test(script)) { const n = (e ? Number(e.v) : 0) + 1; R.set(k, { v: String(n), exp: e?.exp ?? now + Number(args[0]) * 1000 }); return n; }
    if (e?.v !== args[0]) return 0;
    R.set(k, { v: args[1], exp: now + Number(args[2]) * 1000 }); return 1;
  }
  throw new Error("unsupported " + op);
}
const keys = (pre: string) => [...R.keys()].filter((k) => k.startsWith(pre) && rget(k));

// ---------- mock Google ----------
// Google's `code` is a scenario the test picks: {email, verified, scope, rt, mode}.
const CLIENT = "123-smoke.apps.googleusercontent.com";
const revoked: string[] = [], issuedGoogle: string[] = [];
let repeatRevokes = 0; // revokes repeated on purpose by the partial-failure check (one removal, two revoke calls)
const G = "https://www.googleapis.com/auth/";
const fullScope = (route: string, sc: string) => ["openid", G + "userinfo.email", ...SCOPE_SETS[`${route}:${sc}`]].join(" ");
const mock = createServer(async (req, res) => {
  const body = await read(req);
  if (req.url === "/redis") {
    let out: string;
    try { out = JSON.stringify({ result: redis(JSON.parse(body)) }); } catch { return res.writeHead(500).end(); }
    return res.writeHead(200, { "content-type": "application/json" }).end(out);
  }
  const f = new URLSearchParams(body);
  if (req.url === "/revoke") { revoked.push(f.get("token") ?? ""); return res.writeHead(200).end(); }
  if (req.url === "/token") {
    let s: any; try { s = JSON.parse(Buffer.from(f.get("code") ?? "", "base64url").toString()); } catch { return res.writeHead(400).end('{"error":"invalid_grant"}'); }
    if (s.mode === "fail") return res.writeHead(500).end('{"error":"internal"}');
    if (s.mode === "slow") await sleep(11_000);
    const at = "MOCKAT-" + randomBytes(8).toString("hex"), rt = s.rt === false ? undefined : "MOCKRT-" + randomBytes(8).toString("hex");
    const idt = `${b64({ alg: "none" })}.${b64({ iss: s.iss ?? "https://accounts.google.com", aud: f.get("client_id"), sub: createHash("sha256").update(String(s.email).toLowerCase()).digest("hex").slice(0, 21), email: s.email, email_verified: s.verified !== false })}.sig`;
    issuedGoogle.push(at, idt, ...(rt ? [rt] : []));
    try { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ access_token: at, refresh_token: rt, scope: s.scope, id_token: idt, expires_in: 3599 })); } catch { /* client gave up (timeout case) */ }
    return;
  }
  res.writeHead(404).end();
});
await new Promise<void>((r) => mock.listen(0, "127.0.0.1", r));
const MOCK = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;

// ---------- dev servers ----------
const SECRET = randomBytes(24).toString("base64url"), PASS = "smoke-passphrase-123", K1 = randomBytes(32).toString("base64"), K2 = randomBytes(32).toString("base64");
const ALLOW = " Tester@Example.com , other@x.io";
const CRONS = randomBytes(18).toString("base64url");
const logs: string[] = [];
const base = { OAUTH_SECRET: SECRET, OAUTH_PASSPHRASE: PASS, GOOGLE_CLIENT_ID: CLIENT, GOOGLE_CLIENT_SECRET: "mock-secret", TOKEN_ENC_KEY: K1, ALLOWED_GOOGLE_EMAILS: ALLOW,
  UPSTASH_REDIS_REST_URL: MOCK + "/redis", UPSTASH_REDIS_REST_TOKEN: "x", GOOGLE_TOKEN_URL: MOCK + "/token", GOOGLE_REVOKE_URL: MOCK + "/revoke", VERCEL: "", VERCEL_ENV: "", CRON_SECRET: CRONS };
// .env still supplies GOOGLE_REFRESH_TOKEN / GOOGLE_GA_CREDS_JSON (if present) so AC-36 proves they are ignored.
const kids: ChildProcess[] = [];
async function start(port: number, env: Record<string, string>) {
  const k = spawn(process.execPath, ["--import", "tsx", "--env-file-if-exists=.env", "lib/dev.ts"], { env: { ...process.env, ...base, ...env, PORT: String(port) } });
  k.stdout!.on("data", (d) => logs.push(String(d))); k.stderr!.on("data", (d) => logs.push(String(d)));
  kids.push(k);
  for (let i = 0; i < 100; i++) { try { if ((await fetch(`http://127.0.0.1:${port}/.well-known/oauth-authorization-server`)).ok) return k; } catch {} await sleep(100); }
  throw new Error("dev server did not start on " + port);
}
const P = 8811 + Math.floor(Math.random() * 100) * 5;
let s1 = await start(P, {});                                        // main: passphrase on (as on staging)
await start(P + 1, { OAUTH_PASSPHRASE: "" });                       // passphrase retired
await start(P + 2, { TOKEN_ENC_KEY: "" });                          // not configured
await start(P + 3, { ALLOWED_GOOGLE_EMAILS: "" });                  // empty allow-list
const S1 = `http://127.0.0.1:${P}`, S2 = `http://127.0.0.1:${P + 1}`, S3 = `http://127.0.0.1:${P + 2}`, S4 = `http://127.0.0.1:${P + 3}`;

// ---------- helpers ----------
const seen: string[] = []; // every body and Location we received, for AC-21
const ourTokens: string[] = [];
let ipn = 0;
const newIp = () => `10.9.${Math.floor(++ipn / 250)}.${ipn % 250}`;
async function req(url: string, init: RequestInit & { ip?: string } = {}) {
  const r = await fetch(url, { redirect: "manual", ...init, headers: { "x-real-ip": init.ip ?? newIp(), ...(init.headers as Record<string, string>) } });
  const text = await r.text();
  seen.push(text, r.headers.get("location") ?? "");
  return { r, text, loc: r.headers.get("location") ?? "", cookie: r.headers.get("set-cookie") ?? "" };
}
const form = (b: Record<string, string>) => ({ method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(b) });
const CB = "http://localhost:9/cb";
const reg = await (await fetch(S1 + "/oauth/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [CB], client_name: "smoke" }) })).json();
const sign = (p: object) => { const b = b64(p); return `${b}.${createHmac("sha256", SECRET).update(b).digest("base64url")}`; };
const nowS = () => Math.floor(Date.now() / 1000);

type Start = { status: number; text: string; loc: string; cookie: string; gsi: string; state: string; verifier: string; ip: string; ms: number };
async function begin(S: string, route: string, grant: string, o: { pass?: string; ip?: string } = {}): Promise<Start> {
  const verifier = randomBytes(32).toString("base64url"), ip = o.ip ?? newIp(), t0 = Date.now();
  const x = await req(S + "/oauth/authorize", { ip, ...form({ client_id: reg.client_id, redirect_uri: CB, response_type: "code", code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256", state: "s1", resource: `${S}/mcp/${route}`, grant, passphrase: o.pass ?? PASS }) });
  const state = x.loc.startsWith("http") ? new URL(x.loc).searchParams.get("state") ?? "" : "";
  return { status: x.r.status, text: x.text, loc: x.loc, cookie: x.cookie, gsi: /gsi=([^;]+)/.exec(x.cookie)?.[1] ?? "", state, verifier, ip, ms: Date.now() - t0 };
}
const callback = (S: string, st: Start, q: Record<string, string>, cookie: string | null = st.gsi) =>
  req(`${S}/oauth/google/callback?` + new URLSearchParams({ state: st.state, ...q }), { ip: st.ip, headers: cookie === null ? {} : { cookie: `other=1; gsi=${cookie}` } });
const gcode = (s: object) => b64(s);
const okScn = (route: string, sc: string, email = "tester@example.com") => ({ email, scope: fullScope(route, sc) });
async function signin(S: string, route: string, grant: string, scn = okScn(route, grant)) {
  const st = await begin(S, route, grant);
  const cb = await callback(S, st, { code: gcode(scn) });
  const code = cb.loc.startsWith(CB) ? new URL(cb.loc).searchParams.get("code") ?? "" : "";
  ourTokens.push(code);
  return { st, cb, code };
}
const exchange = async (S: string, code: string, verifier: string) => {
  const x = await req(S + "/oauth/token", form({ grant_type: "authorization_code", code, redirect_uri: CB, client_id: reg.client_id, code_verifier: verifier }));
  const j = JSON.parse(x.text || "{}"); ourTokens.push(j.access_token ?? "", j.refresh_token ?? "");
  return { status: x.r.status, j };
};
const refresh = async (S: string, rt: string) => {
  const x = await req(S + "/oauth/token", form({ grant_type: "refresh_token", refresh_token: rt }));
  const j = JSON.parse(x.text || "{}"); ourTokens.push(j.access_token ?? "", j.refresh_token ?? "");
  return { status: x.r.status, j };
};
async function connectTok(S: string, route: string, grant: string) {
  const { st, code } = await signin(S, route, grant);
  return (await exchange(S, code, st.verifier)).j;
}
const ACC = { accept: "application/json, text/event-stream", "content-type": "application/json" };
const mcp = (S: string, route: string, access: string, body: object) => req(`${S}/mcp/${route}`, { method: "POST", headers: { ...ACC, authorization: `Bearer ${access}` }, body: JSON.stringify(body) });
async function tool(S: string, route: string, access: string, name: string, args: object) {
  const c = new Client({ name: "smoke", version: "1.0.0" });
  await c.connect(new StreamableHTTPClientTransport(new URL(`${S}/mcp/${route}`), { requestInit: { headers: { authorization: `Bearer ${access}` } } }));
  const r: any = await c.callTool({ name, arguments: args });
  await c.close();
  const t = String(r.content?.[0]?.text ?? ""); seen.push(t);
  return { isError: !!r.isError, t };
}
const rawHost = (port: number, path: string, host: string, method = "GET", body = "", ctype = "application/x-www-form-urlencoded") =>
  new Promise<{ status: number; headers: Record<string, any> }>((ok) => {
    const rq = httpRequest({ host: "127.0.0.1", port, path, method, headers: { host, "x-real-ip": newIp(), "content-type": ctype } }, (r) => { r.resume(); ok({ status: r.statusCode ?? 0, headers: r.headers }); });
    rq.end(body);
  });
const payload = (t: string) => JSON.parse(Buffer.from(t.split(".")[0], "base64url").toString());

// ================= Epic 1: consent page =================
const pageUrl = (S: string, route: string) => `${S}/oauth/authorize?` + new URLSearchParams({ client_id: reg.client_id, redirect_uri: CB, response_type: "code", code_challenge: "x".repeat(43), code_challenge_method: "S256", resource: `${S}/mcp/${route}` });
const gaPage = (await req(pageUrl(S1, "ga"))).text, gtmPage = (await req(pageUrl(S1, "gtm"))).text;
check("AC-01 GA page: Read-only (checked) and Read and write radios with GA copy", /value=read checked/.test(gaPage) && /value=write>/.test(gaPage) && /Reports and settings\. No changes possible\. Recommended\./.test(gaPage)
  && /Also create and edit key events, custom dimensions and metrics, and annotations in your GA4 properties\./.test(gaPage) && /Continue with Google/.test(gaPage) && !/opt-static/.test(gaPage));
check("AC-01 GTM page copy unchanged", /Get and list\. Recommended\./.test(gtmPage) && /Create, update, delete and publish in your GTM containers/.test(gtmPage));
check("AC-01 GTM page: Read-only (checked) and Read and write radios", /value=read checked/.test(gtmPage) && /value=write>/.test(gtmPage) && /Continue with Google/.test(gtmPage));
check("AC-01 button shows Redirecting… on submit", /b.disabled=true;b.textContent='Redirecting…'/.test(gtmPage));
check("AC-02 passphrase set: field shown", /name=passphrase/.test(gtmPage));
let st = await begin(S1, "gtm", "read", { pass: "wrong-passphrase-xx" });
check("AC-02 wrong passphrase: message after ~1 s, no Google redirect", st.status === 401 && /Wrong passphrase\. Enter the passphrase again\./.test(st.text) && st.ms >= 950 && !st.loc && !st.cookie, `HTTP ${st.status}, ${st.ms} ms`);
st = await begin(S1, "gtm", "write", { pass: "wrong-passphrase-xx" });
check("PRD 1 UI: access level kept on error re-render", /value=write checked/.test(st.text) && !/value=read checked/.test(st.text));
const noPass = (await req(pageUrl(S2, "gtm"))).text;
st = await begin(S2, "gtm", "read", { pass: "" });
check("AC-03 passphrase unset: no field, Continue redirects to Google", !/name=passphrase/.test(noPass) && st.status === 302 && st.loc.startsWith("https://accounts.google.com/o/oauth2/v2/auth?"), `HTTP ${st.status}`);
{
  const ip = newIp(); let last!: Start;
  for (let i = 0; i < 11; i++) last = await begin(S2, "ga", "write", { ip });
  check("AC-04 11th submission in 60 s: Too many attempts", last.status === 429 && /Too many attempts\. Wait one minute, then try again\./.test(last.text), `HTTP ${last.status}`);
}
st = await begin(S1, "ga", "admin");
check("AC-05 tampered access level (admin on GA): Pick an access level", st.status === 400 && /No access level was selected\. Pick Read-only or Read and write, then continue\./.test(st.text) && !st.loc);

// ================= Epic 2: Google hand-off and callback =================
for (const [route, sc, want] of [["ga", "read", `openid email ${G}analytics.readonly`], ["ga", "write", `openid email ${G}analytics.readonly ${G}analytics.edit`], ["gtm", "read", `openid email ${G}tagmanager.readonly`],
  ["gtm", "write", "openid email " + SCOPE_SETS["gtm:write"].join(" ")]] as const) {
  const s = await begin(S1, route, sc), u = new URL(s.loc);
  check(`AC-06 ${route}:${sc} scopes, prompt, offline, own redirect URI (2.18)`, u.searchParams.get("scope") === want && u.searchParams.get("prompt") === "select_account consent"
    && u.searchParams.get("access_type") === "offline" && u.searchParams.get("redirect_uri") === `${S1}/oauth/google/callback` && u.searchParams.get("client_id") === CLIENT, u.searchParams.get("scope") ?? "");
  if (route === "ga") check("AC-07 cookie (localhost): HttpOnly, SameSite=Lax, Path, Max-Age=600, bound to the attempt", /^gsi=[^;]+; HttpOnly; SameSite=Lax; Path=\/oauth\/google\/callback; Max-Age=600$/.test(s.cookie) && payload(s.state).aid === s.gsi, s.cookie);
}
{
  const host = "smoke-test.vercel.app";
  const r = await rawHost(P, "/oauth/authorize", host, "POST", new URLSearchParams({ client_id: reg.client_id, redirect_uri: CB, response_type: "code", code_challenge: "y".repeat(43),
    code_challenge_method: "S256", state: "s", resource: `https://${host}/mcp/ga`, grant: "read", passphrase: PASS }).toString());
  const ck = String(r.headers["set-cookie"] ?? "");
  check("AC-07 cookie on https host: also Secure", r.status === 302 && /HttpOnly; Secure; SameSite=Lax; Path=\/oauth\/google\/callback; Max-Age=600/.test(ck) && String(r.headers.location).includes(encodeURIComponent(`https://${host}/oauth/google/callback`)), ck);
}

// success + replay
const gcredBefore = keys("dev:gcred:").length;
let ok1 = await signin(S1, "gtm", "read");
const okLoc = ok1.cb.loc ? new URL(ok1.cb.loc) : null;
check("PRD 2.16 success: 302 to Claude with code, original state and iss; cookie cleared", ok1.cb.r.status === 302 && !!ok1.code && okLoc?.searchParams.get("state") === "s1" && okLoc?.searchParams.get("iss") === S1 && /^gsi=; Max-Age=0; Path=\/oauth\/google\/callback/.test(ok1.cb.cookie), ok1.cb.loc.slice(0, 80));
check("PRD 2.16 code carries gk and the full resource URL as aud (review F1)", (() => { const c = payload(ok1.code); return typeof c.gk === "string" && c.aud === `${S1}/mcp/gtm` && c.sc === "read"; })());
const gk1 = payload(ok1.code).gk, gkey = `dev:gcred:${gk1}`, ttl = (R.get(gkey)!.exp - Date.now()) / 1000;
check("AC-22 stored credential: env-prefixed key, ciphertext, TTL ~90 d + 5 min", !!rget(gkey) && !/MOCKRT|tester@/.test(rget(gkey)!.v) && ttl > 90 * 86400 + 250 && ttl <= 90 * 86400 + 300, `ttl ${Math.round(ttl)} s`);
const replay = await callback(S1, ok1.st, { code: gcode(okScn("gtm", "read")) });
check("AC-10 replayed callback: already used, nothing new stored", /This sign-in link has already been used\. Go back to Claude and click Connect again\./.test(replay.text) && keys("dev:gcred:").length === gcredBefore + 1);
check("AC-08 (simulated) consent link opened fresh in another client completes", ok1.cb.r.status === 302); // binding happens at POST, so any browser that submits works

// rejections
const rej = async (n: string, scn: object | null, re: RegExp, extra: (x: Awaited<ReturnType<typeof callback>>, s: Start) => boolean = () => true, route = "gtm", sc = "read", S = S1) => {
  const s = await begin(S, route, sc), before = keys("dev:gcred:").length, rv = revoked.length;
  const x = await callback(S, s, scn ? { code: gcode(scn) } : {});
  check(n, re.test(x.text) && !x.loc.includes("code=") && keys("dev:gcred:").length === before && extra(x, s), `HTTP ${x.r.status} rev+${revoked.length - rv}`);
  return x;
};
{
  const s = await begin(S1, "gtm", "read");
  let x = await callback(S1, s, { code: gcode(okScn("gtm", "read")) }, null);
  check("AC-09 Google URL finished in another browser (no cookie): different browser", /This sign-in was started in a different browser\. Open the connection page from Claude in this browser and click Continue with Google again\./.test(x.text) && !x.loc);
  const s2 = await begin(S1, "gtm", "read");
  x = await callback(S1, s2, { code: gcode(okScn("gtm", "read")) }, s.gsi);
  check("AC-09 cookie from a different attempt: different browser", /started in a different browser/.test(x.text) && !x.loc);
  const s3 = await begin(S1, "gtm", "read");
  const tampered = s3.state.slice(0, -2) + (s3.state.endsWith("AA") ? "BB" : "AA");
  x = await req(`${S1}/oauth/google/callback?` + new URLSearchParams({ state: tampered, code: gcode(okScn("gtm", "read")) }), { headers: { cookie: `gsi=${s3.gsi}` } });
  check("AC-11 tampered state: not valid or has expired", /This sign-in link is not valid or has expired\. Go back to Claude and click Connect again\./.test(x.text) && !x.loc);
  x = await req(`${S1}/oauth/google/callback?` + new URLSearchParams({ state: sign({ typ: "gstate", aid: s3.gsi, exp: nowS() - 60 }), code: gcode(okScn("gtm", "read")) }), { headers: { cookie: `gsi=${s3.gsi}` } });
  check("AC-11 expired state (11 min old): not valid or has expired", /not valid or has expired/.test(x.text) && !x.loc);
  R.delete(`dev:att:${s3.gsi}`);
  x = await callback(S1, s3, { code: gcode(okScn("gtm", "read")) });
  check("PRD 2.11 attempt expired in the store: not valid or has expired", /not valid or has expired/.test(x.text) && !x.loc);
  const s4 = await begin(S1, "gtm", "read");
  x = await callback(S1, s4, { error: "access_denied" });
  const l = x.loc ? new URL(x.loc) : null;
  check("AC-12 cancel: back to Claude with error=access_denied and original state", x.r.status === 302 && x.loc.startsWith(CB) && l?.searchParams.get("error") === "access_denied" && l?.searchParams.get("state") === "s1" && !l?.searchParams.get("code"), x.loc);
  const s5 = await begin(S1, "gtm", "read");
  x = await callback(S1, s5, { error: "<b>admin_policy_enforced</b>" + "x".repeat(80) });
  check("AC-13 other Google error: refused page with escaped, truncated code", /Google refused the sign-in \(&#60;b&#62;admin_policy_enforced&#60;\/b&#62;x+\)\. Go back to Claude and click Connect again; if it repeats, check the Google Cloud app settings\./.test(x.text) && !/<b>admin/.test(x.text) && !/x{60}/.test(x.text));
}
const revokedNow = (x: unknown, before: number) => revoked.length === before + 1 && issuedGoogle.includes(revoked[revoked.length - 1]);
{
  let rv = revoked.length;
  await rej("AC-14 email not on allow-list: not allowed, nothing stored, grant revoked", okScn("gtm", "read", "stranger@gmail.com"),
    /The Google account stranger@gmail\.com is not allowed to use this server\. Go back to Claude, click Connect again and pick an allowed account\./, (x) => revokedNow(x, rv));
  rv = revoked.length;
  await rej("AC-15 empty allow-list: every sign-in not allowed", okScn("gtm", "read"), /The Google account tester@example\.com is not allowed/, (x) => revokedNow(x, rv), "gtm", "read", S4);
  const mixed = await signin(S1, "ga", "read", okScn("ga", "read", "TESTER@example.COM"));
  check("AC-16 allow-list is case-insensitive and ignores spaces around commas", mixed.cb.r.status === 302 && !!mixed.code);
  rv = revoked.length;
  await rej("PRD 2.9 unverified email: not verified, grant revoked", { ...okScn("gtm", "read"), verified: false },
    /The Google account's email address is not verified\. Verify it with Google, then click Connect again in Claude\./, (x) => revokedNow(x, rv));
  rv = revoked.length;
  await rej("AC-17 one scope unticked: not all access, grant revoked", { email: "tester@example.com", scope: fullScope("gtm", "write").replace(G + "tagmanager.publish", "") },
    /Google did not grant all the access this connector needs\. Click Connect again in Claude and tick every box on Google's consent screen\./, (x) => revokedNow(x, rv), "gtm", "write");
  rv = revoked.length;
  await rej("GA4 AC-3 GA write with analytics.edit unticked: not all access, grant revoked", { email: "tester@example.com", scope: fullScope("ga", "write").replace(G + "analytics.edit", "") },
    /Google did not grant all the access this connector needs/, (x) => revokedNow(x, rv), "ga", "write");
  await rej("AC-18 token endpoint failure: could not complete", { mode: "fail" }, /Google could not complete the sign-in\. Wait one minute, then click Connect again in Claude\./);
  const t0 = Date.now();
  await rej("AC-18 token endpoint timeout (>10 s): could not complete", { ...okScn("gtm", "read"), mode: "slow" }, /Google could not complete the sign-in/, () => Date.now() - t0 >= 9_900 && Date.now() - t0 < 12_000);
  await rej("PRD 2.12 / F6 id_token with wrong iss: could not complete", { ...okScn("gtm", "read"), iss: "https://evil.example" }, /Google could not complete the sign-in/);
  await rej("PRD 2.12 callback without a code: could not complete", null, /Google could not complete the sign-in/);
  rv = revoked.length;
  await rej("AC-19 no refresh token: no long-term access (not revoked)", { ...okScn("gtm", "read"), rt: false },
    /Google did not return long-term access for this account\. Remove this app at myaccount\.google\.com\/permissions, then click Connect again in Claude\./, () => revoked.length === rv);
  outage = "gcred";
  await rej("AC-20 store outage at the callback: could not save, no code to Claude", okScn("gtm", "read"),
    /The server could not save this connection\. Wait one minute, then click Connect again in Claude\./, (x) => x.r.status === 503 && !x.loc);
  outage = "none";
}

// ================= Epic 3 + AC-24: activation and token rules =================
{
  const a = await signin(S1, "gtm", "read");
  R.delete(`dev:gcred:${payload(a.code).gk}`);
  const fams = keys("dev:fam:").length;
  const e = await exchange(S1, a.code, a.st.verifier);
  check("AC-23 credential deleted before exchange: invalid_grant, no connection", e.status === 400 && e.j.error === "invalid_grant" && e.j.error_description === "Sign-in expired. Reconnect the connector." && keys("dev:fam:").length === fams);
}
{
  const a = await signin(S1, "gtm", "read");
  const t1 = await exchange(S1, a.code, a.st.verifier);
  check("PRD 3.1 exchange ok; access and refresh tokens carry gk", t1.status === 200 && payload(t1.j.access_token).gk === payload(a.code).gk && payload(t1.j.refresh_token).gk === payload(a.code).gk);
  const re = await exchange(S1, a.code, a.st.verifier);
  const dead = await mcp(S1, "gtm", t1.j.access_token, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  check("AC-24 code replay rejected and first family revoked", re.status === 400 && dead.r.status === 401);
  const b = await connectTok(S1, "gtm", "read");
  const r1 = await refresh(S1, b.refresh_token);
  check("AC-24 refresh rotates and keeps gk", r1.status === 200 && r1.j.refresh_token !== b.refresh_token && payload(r1.j.access_token).gk === payload(b.access_token).gk);
  const reuse = await refresh(S1, b.refresh_token), after = await refresh(S1, r1.j.refresh_token);
  const acc = await mcp(S1, "gtm", r1.j.access_token, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  check("AC-24 reuse of an old refresh token revokes the family (refresh + access dead)", reuse.status === 400 && after.status === 400 && acc.r.status === 401);
  const ga = await connectTok(S1, "ga", "read");
  const cross = await mcp(S1, "gtm", ga.access_token, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  check("AC-24 audience binding: GA token rejected on GTM", cross.r.status === 401);
  const hostBound = await new Promise<number>((ok) => {
    const rq = httpRequest({ host: "127.0.0.1", port: P, path: "/mcp/ga", method: "POST", headers: { host: `localhost:${P}`, authorization: `Bearer ${ga.access_token}`, ...ACC } }, (r) => { r.resume(); ok(r.statusCode ?? 0); });
    rq.end("{}");
  });
  check("AC-24 audience binding: token for 127.0.0.1 rejected via Host localhost", hostBound === 401);
  const c = await connectTok(S1, "gtm", "read"), rp = payload(c.refresh_token);
  const old = sign({ ...rp, fat: nowS() - 1 });
  const capped = await refresh(S1, old);
  check("AC-24 90-day cap", capped.status === 400 && /older than 90 days/.test(capped.j.error_description));
  R.set(`dev:famcnt:${rp.fid}`, { v: "3000", exp: Date.now() + 86400_000 });
  const many = await refresh(S1, c.refresh_token);
  check("AC-24 3000-refresh cap", many.status === 400 && /Too many refreshes/.test(many.j.error_description));
}

// ================= Epic 4: tool calls =================
const email = "tester@example.com";
let missGk = "", decGk = ""; // N1: gk of the connections whose credential goes missing / unreadable
const gaTok = await connectTok(S1, "ga", "read"), gtmTok = await connectTok(S1, "gtm", "read");
const list = await mcp(S1, "gtm", gtmTok.access_token, { jsonrpc: "2.0", id: 1, method: "tools/list" });
check("tools/list works on a connected GTM connection", list.r.status === 200 && /gtm_account/.test(list.text));
let t = await tool(S1, "ga", gaTok.access_token, "get_property_details", { property_id: "123456789" });
check("AC-36 GA ignores GOOGLE_GA_CREDS_JSON: runs as the signed-in account (fake credential → rejected)",
  t.isError && t.t === `Google rejected the stored sign-in for ${email}; it was revoked or has expired. Remove and re-add the GA connector in Claude to sign in again.`, t.t);
t = await tool(S1, "gtm", gtmTok.access_token, "gtm_account", { action: "list", accountId: "0" });
check("AC-36 GTM ignores GOOGLE_REFRESH_TOKEN: runs as the signed-in account", t.isError && t.t === `Google rejected the stored sign-in for ${email}; it was revoked or has expired. Remove and re-add the GTM connector in Claude to sign in again.`, t.t);
t = await tool(S1, "gtm", gtmTok.access_token, "gtm_tag", { action: "create", accountId: "1", containerId: "1", workspaceId: "1" });
check("PRD 4.6 GTM read-only: write still blocked in code before Google", t.isError && /read-only/.test(t.t), t.t);
{
  const wt = await connectTok(S1, "gtm", "write");
  check("PRD 4.2 GA and GTM connections have different credentials", payload(gaTok.access_token).gk !== payload(gtmTok.access_token).gk && payload(wt.access_token).gk !== payload(gtmTok.access_token).gk);
}
{
  const d = await connectTok(S1, "gtm", "read");
  missGk = payload(d.access_token).gk;
  R.delete(`dev:gcred:${missGk}`);
  const l = await mcp(S1, "gtm", d.access_token, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  t = await tool(S1, "gtm", d.access_token, "gtm_account", { action: "list", accountId: "0" });
  check("AC-28 credential deleted: tools/list still works, tool call says missing or unreadable", l.r.status === 200 && t.isError
    && t.t === "This connection's Google sign-in is missing or unreadable. Remove and re-add the GTM connector in Claude to sign in again.", t.t);
  const fid = randomBytes(16).toString("base64url");
  R.set(`dev:fam:${fid}`, { v: "x", exp: Date.now() + 3600_000 });
  const legacy = sign({ typ: "access", aud: `${S1}/mcp/ga`, sc: "read", fid, exp: nowS() + 600 });
  t = await tool(S1, "ga", legacy, "get_account_summaries", {});
  check("AC-40 (local) pre-cut-over token without gk: sign-in missing", t.isError && /^This connection's Google sign-in is missing or unreadable\. Remove and re-add the GA connector/.test(t.t), t.t);
}

// ================= Allow-list enforcement, layer 1 (FR1.1 to FR1.5, FR3.2) =================
{
  const audLines = (a: string) => logs.join("").split("\n").filter((l) => l.startsWith("{\"audit\"")).map((l) => JSON.parse(l)).filter((x) => x.audit === a);
  const restart = async (env: Record<string, string>) => { s1.kill(); await new Promise((r) => s1.once("exit", r)); s1 = await start(P, env); };
  const conn = async (route: string, who: string) => { const { st, code } = await signin(S1, route, "read", okScn(route, "read", who)); return (await exchange(S1, code, st.verifier)).j; };
  const gkOf = (j: any) => payload(j.access_token).gk as string, fidOf = (j: any) => payload(j.access_token).fid as string;
  const lst = (j: any, route = "gtm") => mcp(S1, route, j.access_token, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  const callMsg = { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "gtm_account", arguments: { action: "list", accountId: "0" } } };
  const GA = (j: any) => tool(S1, "ga", j.access_token, "get_property_details", { property_id: "123456789" });
  const GTM = (j: any) => tool(S1, "gtm", j.access_token, "gtm_account", { action: "list", accountId: "0" });
  const T = "tester@example.com", O = "other@x.io";
  const tGa = await conn("ga", T), tGtm = await conn("gtm", T), tBatch = await conn("gtm", T), tPart = await conn("gtm", T);
  const oGa = await conn("ga", O), oGtm = await conn("gtm", O), oEmpty = await conn("gtm", O);

  await restart({ ALLOWED_GOOGLE_EMAILS: O });                                        // tester is removed from the list
  const removedBefore = audLines("ACCESS_REMOVED").length, rv = revoked.length;
  const l1 = await lst(tGtm);
  check("FR1.1 removed person: tools/list still works, nothing removed", l1.r.status === 200 && !!R.get(`dev:gcred:${gkOf(tGtm)}`) && audLines("ACCESS_REMOVED").length === removedBefore && revoked.length === rv);
  const x = await GA(tGa);
  check("AC-1 removed person: next tool call fails with the FR1.4 copy", x.isError && x.t === removedMsg(T), x.t);
  const dead = await lst(tGa, "ga");
  check("AC-2 credential, family and access token gone; Google token revoked", !R.get(`dev:gcred:${gkOf(tGa)}`) && !R.get(`dev:fam:${fidOf(tGa)}`) && dead.r.status === 401 && revoked.length === rv + 1 && /^MOCKRT-/.test(revoked[revoked.length - 1]));
  const a1 = audLines("ACCESS_REMOVED").filter((l) => l.connection === gkOf(tGa));
  check("AC-9 exactly one ACCESS_REMOVED (tool_call, masked, no token)", a1.length === 1 && a1[0].trigger === "tool_call" && a1[0].reason === "not_on_allow_list" && a1[0].email === "t***@example.com" && a1[0].google_revoke === "ok");
  const bt = await mcp(S1, "gtm", tBatch.access_token, [{ jsonrpc: "2.0", id: 1, method: "tools/list" }, callMsg]);
  check("FR1.1 JSON-RPC batch with a tools/call removes; its tools/list element answers and its tools/call element carries the removed-user copy", bt.r.status === 200 && !R.get(`dev:gcred:${gkOf(tBatch)}`) && /gtm_account/.test(bt.text) && bt.text.includes(removedMsg(T)) && /"isError":true/.test(bt.text), `HTTP ${bt.r.status} ${bt.text.slice(0, 80)}`);
  const rf = await refresh(S1, tGtm.refresh_token);
  const a3 = audLines("ACCESS_REMOVED").filter((l) => l.connection === gkOf(tGtm));
  check("AC-3 refresh of a removed person: invalid_grant with the copy, no tokens, one ACCESS_REMOVED (refresh)", rf.status === 400 && rf.j.error === "invalid_grant" && rf.j.error_description === removedMsg(T) && !rf.j.access_token && a3.length === 1 && a3[0].trigger === "refresh");
  const rf2 = await refresh(S1, tGtm.refresh_token);
  check("a repeated refresh gives the copy again (tombstone), no second ACCESS_REMOVED", rf2.status === 400 && rf2.j.error_description === removedMsg(T) && audLines("ACCESS_REMOVED").filter((l) => l.connection === gkOf(tGtm)).length === 1);
  const og = await GA(oGa), om = await GTM(oGtm), orf = await refresh(S1, oGtm.refresh_token);
  check("AC-5 an allowed person is unaffected on GA, GTM and refresh", og.isError && /Google rejected the stored sign-in for other@x\.io/.test(og.t) && om.isError && /Google rejected the stored sign-in for other@x\.io/.test(om.t) && orf.status === 200);
  // partial failure (FR2.6): the credential DEL fails -> still denied with the copy; after the fault clears, a repeat completes
  failDelGcred = true;
  const p1 = await GTM(tPart), pr = await refresh(S1, tPart.refresh_token);
  failDelGcred = false;
  check("partial failure: tool call and refresh still deny with the copy while the DEL fails (never fails open)", p1.isError && p1.t === removedMsg(T) && pr.status === 400 && pr.j.error_description === removedMsg(T) && !!R.get(`dev:gcred:${gkOf(tPart)}`) && !!R.get(`dev:gone:${gkOf(tPart)}`));
  R.delete(`dev:rm:${gkOf(tPart)}`); repeatRevokes++;
  const p2 = await refresh(S1, tPart.refresh_token); // the family is already gone (it is deleted before the credential), so the client's next move is a refresh
  check("partial failure: the next refresh completes the removal", p2.status === 400 && p2.j.error_description === removedMsg(T) && !R.get(`dev:gcred:${gkOf(tPart)}`) && !R.get(`dev:fam:${fidOf(tPart)}`) && audLines("ACCESS_REMOVED").filter((l) => l.connection === gkOf(tPart)).length === 1);

  await restart({ ALLOWED_GOOGLE_EMAILS: "" });                                       // FR3.2: empty list
  const rvE = revoked.length, remE = audLines("ACCESS_REMOVED").length;
  const e1 = await GTM(oEmpty), e2 = await refresh(S1, oEmpty.refresh_token);
  check("AC-7 empty list: tool call says try later, refresh is 503, nothing revoked or deleted", e1.isError && e1.t === unavailableMsg && e2.status === 503 && !e2.j.access_token
    && !!R.get(`dev:gcred:${gkOf(oEmpty)}`) && !!R.get(`dev:fam:${fidOf(oEmpty)}`) && revoked.length === rvE && audLines("ACCESS_REMOVED").length === remE, `${e1.t} ${e2.status}`);
  await restart({ TOKEN_ENC_KEY: "" });                                               // FR3.2: invalid config
  const k1 = await GTM(oEmpty), k2 = await refresh(S1, oEmpty.refresh_token);
  check("FR3.2 invalid config: tool call says try later, refresh is 503, nothing deleted", k1.isError && k1.t === unavailableMsg && k2.status === 503 && !!R.get(`dev:gcred:${gkOf(oEmpty)}`), `${k1.t} ${k2.status}`);

  await restart({});                                                                  // list restored (tester and other)
  const back = await GTM(oEmpty), brf = await refresh(S1, oEmpty.refresh_token);
  check("AC-7 restored list: the same connection works again without a reconnect", back.isError && /Google rejected the stored sign-in for other@x\.io/.test(back.t) && brf.status === 200, back.t);
  const nt = await conn("gtm", T), ng = await GTM(nt);
  check("AC-6 / FR1.5 re-added person reconnects and works", ng.isError && /Google rejected the stored sign-in for tester@example\.com/.test(ng.t), ng.t);
}

// ================= Allow-list enforcement, layer 2: the daily sweep (FR2.1 to FR2.6) =================
{
  const audLines = (a: string) => logs.join("").split("\n").filter((l) => l.startsWith("{\"audit\"")).map((l) => JSON.parse(l)).filter((x) => x.audit === a);
  const restart = async (env: Record<string, string>) => { s1.kill(); await new Promise((r) => s1.once("exit", r)); s1 = await start(P, env); };
  const conn = async (route: string, who: string) => { const { st, code } = await signin(S1, route, "read", okScn(route, "read", who)); return (await exchange(S1, code, st.verifier)).j; };
  const gkOf = (j: any) => payload(j.access_token).gk as string;
  const sweepAt = (S: string, auth?: string) => req(`${S}/api/sweep`, { headers: auth ? { authorization: auth } : {} });
  const T = "tester@example.com", O = "other@x.io";
  const idle1 = await conn("gtm", T), idle2 = await conn("ga", T), keep = await conn("gtm", O);
  await restart({ ALLOWED_GOOGLE_EMAILS: O });                                         // tester removed; idle1 and idle2 are never used again
  const snap = [...R.keys()].filter((k) => k.includes(":gcred:")).sort().join();
  const no = await sweepAt(S1), bad = await sweepAt(S1, "Bearer wrong-secret-wrong-secret");
  check("AC-8 sweep without or with a wrong CRON_SECRET: 401 and nothing happens", no.r.status === 401 && bad.r.status === 401 && [...R.keys()].filter((k) => k.includes(":gcred:")).sort().join() === snap && !audLines("ALLOWLIST_SWEEP").length);
  const rv = revoked.length;
  const ok1 = await sweepAt(S1, `Bearer ${CRONS}`), j1 = JSON.parse(ok1.text || "{}");
  check("AC-4 sweep: idle removed connections are deleted and revoked with no request from the person", ok1.r.status === 200 && j1.revoked >= 2 && j1.failed === 0 && !R.get(`dev:gcred:${gkOf(idle1)}`) && !R.get(`dev:gcred:${gkOf(idle2)}`)
    && !!R.get(`dev:gcred:${gkOf(keep)}`) && revoked.length - rv === j1.revoked, ok1.text);
  const sw = audLines("ALLOWLIST_SWEEP");
  check("AC-9 one ALLOWLIST_SWEEP per run, counts only, no @ and no token", sw.length === 1 && sw[0].checked >= 3 && sw[0].revoked === j1.revoked && !JSON.stringify(sw[0]).includes("@") && audLines("ACCESS_REMOVED").filter((l) => l.trigger === "sweep" && l.connection === gkOf(idle1)).length === 1);
  const t1 = await tool(S1, "gtm", idle1.access_token, "gtm_account", { action: "list", accountId: "0" });
  check("FR2.2 a swept connection fails with the FR1.4 copy on its next request", t1.isError && t1.t === removedMsg(T), t1.t);
  const rv2 = revoked.length, ok2 = await sweepAt(S1, `Bearer ${CRONS}`), j2 = JSON.parse(ok2.text || "{}");
  check("AC-12 second sweep does nothing", ok2.r.status === 200 && j2.revoked === 0 && j2.failed === 0 && revoked.length === rv2 && audLines("ALLOWLIST_SWEEP").length === 2);

  // AC-11: the production sweep touches only prd: keys, the preview (staging) sweep only stg: keys
  const mkCred = (key: string, email: string) => { const gk = key.split(":gcred:")[1]; R.set(key, { v: seal(Buffer.from(K1, "base64"), `gcred:${gk}`, { rt: "MOCKRT-" + gk, sub: "1", email, sc: "read", ts: 1 }), exp: Date.now() + 3600_000 }); };
  mkCred("prd:gcred:P1", T); mkCred("stg:gcred:S1", T); mkCred("dev:gcred:D1", T);
  const SP = `http://127.0.0.1:${P + 4}`, SS = `http://127.0.0.1:${P + 5}`;
  await start(P + 4, { VERCEL_ENV: "production", ALLOWED_GOOGLE_EMAILS: O });
  await start(P + 5, { VERCEL_ENV: "preview", ALLOWED_GOOGLE_EMAILS: O });
  const sp = await sweepAt(SP, `Bearer ${CRONS}`);
  check("AC-11 production sweep removes prd: and leaves stg: and dev: alone", sp.r.status === 200 && !R.get("prd:gcred:P1") && !!R.get("stg:gcred:S1") && !!R.get("dev:gcred:D1"), sp.text);
  const ss = await sweepAt(SS, `Bearer ${CRONS}`);
  check("AC-11 staging sweep removes stg: and leaves dev: alone", ss.r.status === 200 && !R.get("stg:gcred:S1") && !!R.get("dev:gcred:D1"), ss.text);
  const envs = audLines("ALLOWLIST_SWEEP").map((l) => l.env);
  check("FR2.5 the sweep summary names its environment", envs.includes("production") && envs.includes("staging"), envs.join());
  await restart({});                                                                    // list restored for the sections that follow
}

// ================= Epic 7 =================
{
  const r = await rawHost(P, "/oauth/google/callback", "evil.example.com");
  check("AC-37 callback with a disallowed Host: 403", r.status === 403);
  const ip = newIp(); let last!: Awaited<ReturnType<typeof req>>;
  for (let i = 0; i < 61; i++) last = await req(`${S1}/oauth/google/callback?state=x`, { ip });
  check("AC-37 61st callback in a minute from one IP: 429 page", last.r.status === 429 && /Too many requests\. Wait one minute, then click Connect again in Claude\./.test(last.text) && /^gsi=; Max-Age=0/.test(last.cookie), `HTTP ${last.r.status}`);
  const s = await begin(S1, "gtm", "read");
  outage = "all";
  const x = await callback(S1, s, { code: gcode(okScn("gtm", "read")) });
  outage = "none";
  check("AC-38 unexpected error: generic page, no stack/token/email", x.r.status === 500 && /Something went wrong on the server\. Go back to Claude and click Connect again\./.test(x.text) && !/at |Error|tester@|MOCK/.test(x.text));
}
st = await begin(S3, "gtm", "read");
check("AC-33 TOKEN_ENC_KEY missing: not configured page, no redirect", st.status === 503 && /Google sign-in is not configured on this server\. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and TOKEN_ENC_KEY in Vercel, then redeploy\./.test(st.text) && !st.loc && !st.cookie);

// ================= key change (AC-28): restart the main server with a new TOKEN_ENC_KEY =================
{
  const before = await connectTok(S1, "gtm", "read");
  decGk = payload(before.access_token).gk;
  s1.kill(); await new Promise((r) => s1.once("exit", r));
  s1 = await start(P, { TOKEN_ENC_KEY: K2 });
  t = await tool(S1, "gtm", before.access_token, "gtm_account", { action: "list", accountId: "0" });
  check("AC-28 TOKEN_ENC_KEY changed: tool call says missing or unreadable", t.isError && /^This connection's Google sign-in is missing or unreadable/.test(t.t), t.t);
}

// ================= AC-21, AC-39: nothing leaks; audit lines =================
await sleep(300);
const out = logs.join("");
const secrets = [...issuedGoogle, ...ourTokens.filter(Boolean)];
check("AC-21 no Google token in any response body or redirect", !seen.some((s) => issuedGoogle.some((g) => s.includes(g))));
check("AC-21/39 no Google token, our code or our token in server logs", !secrets.some((s) => out.includes(s)) && !/MOCKRT|MOCKAT/.test(out));
const audits = out.split("\n").filter((l) => l.startsWith("{\"audit\"")).map((l) => JSON.parse(l));
const by = (a: string) => audits.filter((x) => x.audit === a);
const reasons = new Set(by("SIGNIN_REJECTED").map((x) => x.reason.replace(/:.*/, "")));
check("AC-39 every audit action is written", ["SIGNIN_COMPLETED", "SIGNIN_REJECTED", "SIGNIN_CANCELLED", "GOOGLE_GRANT_REVOKED", "GOOGLE_CREDENTIAL_REJECTED", "ACCESS_REMOVED"].every((a) => by(a).length > 0), [...new Set(audits.map((x) => x.audit))].join(","));
check("AC-39 every rejection reason code appears", ["bad_state", "state_used", "cookie_mismatch", "google_error", "token_exchange_failed", "email_unverified", "email_not_allowed", "partial_scope", "no_refresh_token", "store_unavailable"].every((r) => reasons.has(r)), [...reasons].join(","));
check("R1 no non-audit server log line has the full test email", !out.split("\n").some((l) => !l.startsWith("{\"audit\"") && /tester@example\.com/i.test(l)));
check("AC-39 emails in audit lines are masked", audits.every((x) => !/@/.test(JSON.stringify(x)) || /"email":"[^"@]\*\*\*@[^"]+"/.test(JSON.stringify(x))) && !/tester@example|stranger@gmail/i.test(audits.map((x) => JSON.stringify(x)).join("")));
check("AC-39 one GOOGLE_GRANT_REVOKED or ACCESS_REMOVED per revocation, all ok", by("GOOGLE_GRANT_REVOKED").length + by("ACCESS_REMOVED").length === revoked.length - repeatRevokes && by("GOOGLE_GRANT_REVOKED").every((x) => x.outcome === "ok") && by("ACCESS_REMOVED").every((x) => x.google_revoke === "ok"), `${by("GOOGLE_GRANT_REVOKED").length}+${by("ACCESS_REMOVED").length} vs ${revoked.length}`);
check("AC-9 every ACCESS_REMOVED has the PRD fields, a masked email and a known trigger; every ALLOWLIST_SWEEP has no @", by("ACCESS_REMOVED").length > 0 && by("ACCESS_REMOVED").every((x) => x.reason === "not_on_allow_list" && ["tool_call", "refresh", "sweep"].includes(x.trigger) && typeof x.connection === "string" && /^[^@*]\*\*\*@[^@]+$/.test(x.email))
  && by("ALLOWLIST_SWEEP").length > 0 && by("ALLOWLIST_SWEEP").every((x) => !JSON.stringify(x).includes("@")), `${by("ACCESS_REMOVED").length} removals, ${by("ALLOWLIST_SWEEP").length} sweeps`);
check("AC-39 one SIGNIN_COMPLETED per successful callback", by("SIGNIN_COMPLETED").length === ourTokens.filter((x) => x && payload(x).typ === "code").length);
check("AC-39 GOOGLE_CREDENTIAL_REJECTED reasons seen: missing, decrypt_failed, unauthorized", ["missing", "decrypt_failed", "unauthorized"].every((r) => by("GOOGLE_CREDENTIAL_REJECTED").some((x) => x.reason === r)), by("GOOGLE_CREDENTIAL_REJECTED").map((x) => x.reason).join(","));
check("N1 GOOGLE_CREDENTIAL_REJECTED connection is the connection's gk", ([["unauthorized", payload(gtmTok.access_token).gk], ["missing", missGk], ["decrypt_failed", decGk]] as const)
  .every(([r, gk]) => gk && by("GOOGLE_CREDENTIAL_REJECTED").some((x) => x.reason === r && x.connection === gk)), JSON.stringify(by("GOOGLE_CREDENTIAL_REJECTED").map((x) => [x.reason, x.connection])));

// ================= GA4 expansion: access level decides the tool list (tools/list needs no Google credential) =================
async function gaList(S: string, route: string, access: string) {
  const c = new Client({ name: "smoke", version: "1.0.0" });
  await c.connect(new StreamableHTTPClientTransport(new URL(`${S}/mcp/${route}`), { requestInit: { headers: { authorization: `Bearer ${access}` } } }));
  const t = (await c.listTools()).tools, n = c.getServerVersion()?.name;
  await c.close();
  return { names: t.map((x) => x.name), n };
}
{
  const GA_READ = ["get_account_summaries", "get_property_details", "list_google_ads_links", "list_key_events", "get_custom_dimensions_and_metrics", "run_report", "run_realtime_report", "get_metadata", "check_compatibility", "run_pivot_report", "batch_run_reports", "run_funnel_report", "get_property_quotas_snapshot", "run_access_report", "list_data_streams", "list_firebase_links", "list_bigquery_links", "list_audiences", "list_channel_groups", "list_calculated_metrics", "list_annotations", "get_enhanced_measurement_settings", "get_data_retention_settings"];
  const rd = await connectTok(S1, "ga", "read"), wr = await connectTok(S1, "ga", "write");
  const lr = await gaList(S1, "ga", rd.access_token), lw = await gaList(S1, "ga", wr.access_token);
  check("GA4 AC-4 read connection lists all 23 GA read tools and is named ga (read-only)", GA_READ.length === 23 && lr.names.length === 23 && GA_READ.every((x) => lr.names.includes(x)) && lr.n === "ga (read-only)", lr.names.join(","));
  const GA_WRITE = ["create_key_event", "update_key_event", "delete_key_event", "create_custom_dimension", "update_custom_dimension", "create_custom_metric", "update_custom_metric", "create_annotation", "update_annotation", "delete_annotation", "search_change_history_events"];
  check("GA4 AC-5 read connection lists no write tool", GA_WRITE.every((x) => !lr.names.includes(x)));
  check("GA4 AC-6 write connection lists all 34 tools and is named ga (read+write)", lw.names.length === 34 && [...GA_READ, ...GA_WRITE].every((x) => lw.names.includes(x)) && lw.n === "ga (read+write)", lw.names.join(","));
  check("GA4 FR1.3 token level follows the human's choice", payload(rd.access_token).sc === "read" && payload(wr.access_token).sc === "write");
}

for (const k of kids) k.kill();
mock.close();
console.log(bad ? `\n${bad} FAILED` : "\nall checks passed");
process.exit(bad ? 1 : 0);
