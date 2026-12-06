import type { IncomingMessage, ServerResponse } from "node:http";
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { HttpError, clientIp, hostOk, limited, readBody } from "./guard.js";
import { casKey, delKey, getKey, incrKey, requireStore, setKey } from "./store.js";
import { audit, gUrl, googleCfg, googleRevoke, googleScope, googleToken, mask, removedMsg, scopeOk, seal } from "./google.js";
import { goneEmail, readCred, removeAccess } from "./allow.js";

/** Routes and the scopes a human may grant on each. The human picks on the login page; the client's request is ignored. */
export const SCOPES = { ga: ["read", "write"], gtm: ["read", "write"] } as const;
export type RouteName = keyof typeof SCOPES;
export const ROUTE_NAMES = Object.keys(SCOPES) as RouteName[];

const nowS = () => Math.floor(Date.now() / 1000);
const rid = () => randomBytes(16).toString("base64url");
const ACCESS_TTL = 3600;              // 1 h
const REFRESH_TTL = 30 * 86400;       // sliding 30 d
const FAMILY_MAX_AGE = 90 * 86400;    // absolute cap: reconnect after 90 d
const FAMILY_MAX_REFRESHES = 3000;    // a buggy client refreshing in a loop gets cut off

// ---- signed tokens (HMAC). Change OAUTH_SECRET to invalidate every token at once. ----
function secret() {
  const s = process.env.OAUTH_SECRET;
  if (!s || s.length < 32) throw new Error("OAUTH_SECRET is missing or shorter than 32 chars");
  return s;
}
const mac = (b: string) => createHmac("sha256", secret()).update(b).digest("base64url");
const sign = (p: object) => { const b = Buffer.from(JSON.stringify(p)).toString("base64url"); return `${b}.${mac(b)}`; };
function verify(t: unknown, typ: string): any | null {
  if (typeof t !== "string") return null;
  const parts = t.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const [b, m] = parts;
  const x = Buffer.from(m), y = Buffer.from(mac(b));
  if (x.length !== y.length || !timingSafeEqual(x, y)) return null;
  try {
    const p = JSON.parse(Buffer.from(b, "base64url").toString());
    return p.typ === typ && (!p.exp || p.exp > nowS()) ? p : null;
  } catch { return null; }
}

export const baseUrl = (req: IncomingMessage) => {
  const h = req.headers.host ?? "";
  return `${/^(localhost|127\.0\.0\.1)(:|$)/.test(h) ? "http" : "https"}://${h}`;
};
const resourceUrl = (base: string, route: string) => `${base}/mcp/${route}`;

/**
 * Validates the bearer token for this route. Returns the token payload or null.
 * Audience must be this exact host-bound resource URL, and the token family must still be live
 * (so revoking a family on refresh-token reuse also kills its access tokens immediately).
 */
export async function bearer(req: IncomingMessage, route: string): Promise<{ sc: string; gk?: string; fid?: string } | null> {
  const m = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? "");
  const p = m && verify(m[1], "access");
  if (!p) return null;
  const want = resourceUrl(baseUrl(req), route);
  if (p.aud !== want) {
    console.error(`token rejected: aud mismatch (got ${JSON.stringify(String(p.aud).slice(0, 120))}, want ${want})`);
    return null;
  }
  if (!(await getKey(`fam:${p.fid}`))) return null; // family revoked or expired
  return p;
}
export const challenge = (req: IncomingMessage, route: string) =>
  `Bearer resource_metadata="${baseUrl(req)}/.well-known/oauth-protected-resource/mcp/${route}"`;

// ---- helpers ----
const json = (res: ServerResponse, code: number, body: unknown) =>
  res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify(body));
const html = (res: ServerResponse, code: number, body: string) =>
  res.writeHead(code, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", "content-security-policy": "frame-ancestors 'none'" }).end(body);
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const obj = (b: unknown) => { if (!b || typeof b !== "object" || Array.isArray(b)) throw new HttpError(400, "Body must be an object"); return b as Record<string, any>; };
async function body(req: IncomingMessage): Promise<Record<string, any>> {
  const raw = await readBody(req);
  if ((req.headers["content-type"] ?? "").includes("json")) {
    try { return obj(JSON.parse(raw || "{}")); } catch { throw new HttpError(400, "Invalid JSON"); }
  }
  return Object.fromEntries(new URLSearchParams(raw));
}
const redirectOk = (u: unknown) => {
  if (typeof u !== "string") return false;
  try { new URL(u); } catch { return false; } // rejects ports > 65535 and other malformed URLs
  return /^https:\/\/([a-z0-9-]+\.)?(claude\.ai|claude\.com)\//.test(u) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?\//.test(u);
};
const CSS = `
:root{--bg:#f4f5f7;--card:#fff;--fg:#1a1d21;--mute:#5f6670;--line:#e2e5e9;--accent:#2f5bea;--ok:#127a3f;--okbg:#e7f6ed;--bad:#b42318;--badbg:#fdecea;--warnbg:#fff7e6}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#181b21;--fg:#e8eaed;--mute:#9aa1ab;--line:#2a2f37;--accent:#7b9bff;--ok:#5fd08f;--okbg:#14291d;--bad:#ff8a80;--badbg:#3a1717;--warnbg:#33290f}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;padding:16px}
.card{width:100%;max-width:420px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px;box-shadow:0 8px 30px rgba(0,0,0,.06)}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mute);margin:0 0 20px}
dl{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;margin:0 0 16px;font-size:14px}dt{color:var(--mute)}dd{margin:0;font-weight:600;word-break:break-all}
.host{display:flex;gap:8px;align-items:center;padding:10px 12px;border-radius:10px;font-size:14px;margin-bottom:18px}
.host.ok{background:var(--okbg);color:var(--ok)}.host.bad{background:var(--badbg);color:var(--bad)}
fieldset{border:0;padding:0;margin:0 0 16px}legend{font-size:13px;color:var(--mute);margin-bottom:8px;padding:0}
.opt{display:flex;gap:10px;align-items:flex-start;border:1px solid var(--line);border-radius:10px;padding:12px;margin-bottom:8px;cursor:pointer}
.opt:has(input:checked){border-color:var(--accent);box-shadow:0 0 0 1px var(--accent)}.opt.warn:has(input:checked){background:var(--warnbg)}
.opt input{margin-top:3px;accent-color:var(--accent)}.opt span{display:flex;flex-direction:column}.opt small{color:var(--mute);font-size:13px}
label.pw{display:block;font-size:13px;color:var(--mute);margin-bottom:6px}
input[type=password]{width:100%;padding:11px 12px;border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--fg);font-size:15px}
input[type=password]:focus{outline:2px solid var(--accent);outline-offset:1px;border-color:transparent}
button{width:100%;margin-top:16px;padding:12px;border:0;border-radius:10px;background:var(--accent);color:#fff;font-size:15px;font-weight:600;cursor:pointer}button:hover{filter:brightness(1.08)}
.err{background:var(--badbg);color:var(--bad);padding:10px 12px;border-radius:10px;font-size:14px;margin-bottom:14px}
.foot{color:var(--mute);font-size:12px;margin:16px 0 0;text-align:center}
.msg{margin:0 0 8px}
`;
/** Shared card shell: same look and dark mode for the consent form and every error page. */
const page = (title: string, inner: string) => `<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>${CSS}</style>
<body><main class=card>${inner}
</main></body></html>`;
const NOT_CONFIGURED = "Google sign-in is not configured on this server. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and TOKEN_ENC_KEY in Vercel, then redeploy.";
/** Callback error copy, exactly the PRD Epic 2 and Epic 7 tables. */
const CB_MSG = {
  bad_state: "This sign-in link is not valid or has expired. Go back to Claude and click Connect again.",
  state_used: "This sign-in link has already been used. Go back to Claude and click Connect again.",
  cookie_mismatch: "This sign-in was started in a different browser. Open the connection page from Claude in this browser and click Continue with Google again.",
  token_exchange_failed: "Google could not complete the sign-in. Wait one minute, then click Connect again in Claude.",
  email_unverified: "The Google account's email address is not verified. Verify it with Google, then click Connect again in Claude.",
  partial_scope: "Google did not grant all the access this connector needs. Click Connect again in Claude and tick every box on Google's consent screen.",
  no_refresh_token: "Google did not return long-term access for this account. Remove this app at myaccount.google.com/permissions, then click Connect again in Claude.",
  store_unavailable: "The server could not save this connection. Wait one minute, then click Connect again in Claude.",
  server_error: "Something went wrong on the server. Go back to Claude and click Connect again.",
  rate_limited: "Too many requests. Wait one minute, then click Connect again in Claude.",
};
const failPage = (res: ServerResponse, code: number, msg: string, route?: string) =>
  html(res, code, page("Sign-in failed", `<h1>Sign-in failed</h1><p class=msg>${msg}</p>${route ? `<p class=foot>${route === "ga" ? "Google Analytics (GA4)" : "Google Tag Manager"}</p>` : ""}`));
const eqStr = (a: string, b: string) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };
const store = () => { try { requireStore(); } catch { throw new HttpError(503, "Token store is not configured on the server"); } };

export async function oauthHandle(req: IncomingMessage, res: ServerResponse, p: string, route: string) {
  const gcb = p === "gcb"; // the Google callback is a browser page: HTML errors (review F2), cookie always cleared
  if (gcb) res.setHeader("set-cookie", "gsi=; Max-Age=0; Path=/oauth/google/callback");
  if (!hostOk(req.headers.host)) return json(res, 403, { error: "host_not_allowed" });
  if (await limited(`oauth:${clientIp(req)}`, 60)) return gcb ? failPage(res, 429, CB_MSG.rate_limited) : json(res, 429, { error: "rate_limited" });
  try { return await oauthInner(req, res, p, route); }
  catch (e) {
    if (gcb) { console.error("google callback error:", (e as Error).message); return failPage(res, 500, CB_MSG.server_error); }
    if (e instanceof HttpError) return json(res, e.status, { error: e.status === 503 ? "temporarily_unavailable" : "invalid_request", error_description: e.message });
    console.error("oauth error:", (e as Error).message);
    return json(res, 500, { error: "server_error" });
  }
}

async function oauthInner(req: IncomingMessage, res: ServerResponse, p: string, route: string) {
  const base = baseUrl(req);

  if (p === "prm" && (ROUTE_NAMES as string[]).includes(route))
    return json(res, 200, {
      resource: resourceUrl(base, route), authorization_servers: [base], bearer_methods_supported: ["header"],
      scopes_supported: SCOPES[route as RouteName],
    });

  if (p === "as")
    return json(res, 200, {
      issuer: base, authorization_endpoint: `${base}/oauth/authorize`, token_endpoint: `${base}/oauth/token`,
      registration_endpoint: `${base}/oauth/register`, response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"], scopes_supported: ["read", "write"],
      authorization_response_iss_parameter_supported: true,
    });

  if (p === "register" && req.method === "POST") {
    if (await limited(`reg:${clientIp(req)}`, 20, 3600)) return json(res, 429, { error: "rate_limited", error_description: "Max 20 registrations per hour" });
    const b = await body(req);
    const uris: unknown[] = Array.isArray(b.redirect_uris) ? b.redirect_uris : [];
    if (!uris.length || uris.length > 10 || !uris.every(redirectOk))
      return json(res, 400, { error: "invalid_redirect_uri", error_description: "Only claude.ai / claude.com or localhost redirect URIs are accepted." });
    const nm = String(b.client_name ?? "unnamed client").slice(0, 80);
    return json(res, 201, {
      client_id: sign({ typ: "client", ru: uris, nm }), redirect_uris: uris, client_name: nm,
      token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    });
  }

  if (p === "authorize") {
    const q = req.method === "POST" ? await body(req) : Object.fromEntries(new URL(req.url ?? "", "http://x").searchParams);
    const client = verify(q.client_id, "client");
    if (!client || typeof q.redirect_uri !== "string" || !client.ru.includes(q.redirect_uri)) return html(res, 400, "<h3>Invalid client or redirect_uri.</h3>");
    if (q.response_type !== "code" || q.code_challenge_method !== "S256" || typeof q.code_challenge !== "string" || !q.code_challenge)
      return html(res, 400, "<h3>PKCE (S256) with response_type=code is required.</h3>");
    // resource is mandatory and must be exactly one of OUR route URLs (host-bound); no wildcard tokens.
    const aud = ROUTE_NAMES.find((n) => q.resource === resourceUrl(base, n));
    if (!aud) return html(res, 400, `<h3>Invalid or missing resource. Expected one of: ${ROUTE_NAMES.map((n) => esc(resourceUrl(base, n))).join(", ")}</h3>`);
    const allowed = SCOPES[aud] as readonly string[];
    const redirectHost = new URL(q.redirect_uri).host;

    const hidden = ["client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "state", "resource"]
      .map((k) => `<input type=hidden name="${k}" value="${esc(String(q[k] ?? ""))}">`).join("");
    const trustedHost = /(^|\.)(claude\.ai|claude\.com)$/.test(redirectHost);
    const COPY = { ga: ["Reports and settings. No changes possible. Recommended.", "Also create and edit key events, custom dimensions and metrics, and annotations in your GA4 properties."],
      gtm: ["Get and list. Recommended.", "Create, update, delete and publish in your GTM containers"] } as const;
    const serverName = aud === "ga" ? "Google Analytics (GA4)" : "Google Tag Manager";
    const passOn = !!process.env.OAUTH_PASSPHRASE; // PRD 1.2/1.3: the field exists only while the flag is set
    const form = (msg = "", sel = "read") => page(`Authorize ${serverName}`, `
<h1>Authorize ${esc(serverName)}</h1><p class=sub>Connect this server to your assistant.</p>
<dl><dt>Client</dt><dd>${esc(client.nm ?? "unnamed client")}</dd><dt>Server</dt><dd>${esc(base.replace(/^https?:\/\//, ""))}/mcp/${esc(aud)}</dd></dl>
<div class="host ${trustedHost ? "ok" : "bad"}">${trustedHost ? "&#10003;" : "&#9888;"} Sends you back to <b>${esc(redirectHost)}</b></div>
${trustedHost ? "" : `<p class=err>This is not claude.ai or claude.com. Only continue if you started this connection yourself.</p>`}
${msg ? `<p class=err role=alert>${msg}</p>` : ""}
<form method=post onsubmit="var b=this.querySelector('button');b.disabled=true;b.textContent='Redirecting…'">${hidden}<fieldset><legend>Access level</legend>
<label class=opt><input type=radio name=grant value=read${sel === "write" ? "" : " checked"}><span><b>Read-only</b><small>${COPY[aud][0]}</small></span></label>
<label class="opt warn"><input type=radio name=grant value=write${sel === "write" ? " checked" : ""}><span><b>Read and write</b><small>${COPY[aud][1]}</small></span></label></fieldset>
${passOn ? `<label class=pw for=pp>Passphrase</label><input id=pp type=password name=passphrase autocomplete=current-password autofocus required>` : ""}
<button type=submit>Continue with Google</button></form>
<p class=foot>Only continue if you just clicked Connect in Claude.</p>`);
    if (req.method !== "POST") return html(res, 200, form());

    // every attempt counts, per client IP, checked BEFORE comparing. Fails closed if the store is down.
    const sc = String(q.grant ?? "");
    let tooMany = true;
    try { tooMany = (await incrKey(`rl:auth:${clientIp(req)}`, 60)) > 10; } catch (e) { console.error("auth limiter store error:", (e as Error).message); }
    if (tooMany) return html(res, 429, form("Too many attempts. Wait one minute, then try again.", sc));
    const pass = process.env.OAUTH_PASSPHRASE ?? "";
    if (passOn && (pass.length < 12 || !eqStr(String(q.passphrase ?? ""), pass))) {
      await new Promise((r) => setTimeout(r, 1000));
      return html(res, 401, form("Wrong passphrase. Enter the passphrase again.", sc));
    }
    if (!allowed.includes(sc)) return html(res, 400, form("No access level was selected. Pick Read-only or Read and write, then continue."));

    // Hand off to Google (LLD §5.4 item 3). The attempt lives server-side; state only names it.
    const cfg = googleCfg();
    if (!cfg) return html(res, 503, page("Sign-in unavailable", `<h1>Sign-in unavailable</h1><p>${NOT_CONFIGURED}</p>`));
    const aid = rid();
    try { await setKey(`att:${aid}`, JSON.stringify({ cid: q.client_id, ru: q.redirect_uri, ch: q.code_challenge, st: q.state ?? "", route: aud, sc }), 600); }
    catch (e) { console.error("attempt store error:", (e as Error).message); return failPage(res, 503, CB_MSG.store_unavailable); }
    const g = new URL(gUrl("GOOGLE_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth"));
    for (const [k, v] of Object.entries({
      client_id: cfg.id, redirect_uri: `${base}/oauth/google/callback`, response_type: "code", scope: googleScope(aud, sc),
      access_type: "offline", prompt: "select_account consent", include_granted_scopes: "false",
      state: sign({ typ: "gstate", aid, exp: nowS() + 600 }),
    })) g.searchParams.set(k, v);
    return void res.writeHead(302, {
      location: g.toString(), "cache-control": "no-store",
      "set-cookie": `gsi=${aid}; HttpOnly;${base.startsWith("https:") ? " Secure;" : ""} SameSite=Lax; Path=/oauth/google/callback; Max-Age=600`,
    }).end();
  }

  if (p === "gcb" && req.method === "GET") {
    // The cookie is cleared on every callback response by oauthHandle. Checks run in the LLD §5.4 item 4 order.
    const q = Object.fromEntries(new URL(req.url ?? "", "http://x").searchParams);
    const ip = clientIp(req);
    const s = verify(q.state, "gstate"); // signature first: forged states cost no store calls
    const raw = s && typeof s.aid === "string" ? await getKey(`att:${s.aid}`) : null;
    const att: { cid: string; ru: string; ch: string; st: string; route: string; sc: string } | null = raw ? JSON.parse(raw) : null;
    const reject = (reason: string, msg: string, extra: Record<string, unknown> = {}, code = 400) => {
      audit("SIGNIN_REJECTED", { reason, aid: s?.aid, connector: att?.route, access: att?.sc, ip, email: "unknown", ...extra });
      return failPage(res, code, msg, att?.route);
    };
    if (!s || !att) return reject("bad_state", CB_MSG.bad_state);
    if (!(await setKey(`attu:${s.aid}`, "1", 600, true))) return reject("state_used", CB_MSG.state_used);
    const gsi = /(?:^|;\s*)gsi=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
    if (!gsi || !eqStr(gsi, s.aid)) return reject("cookie_mismatch", CB_MSG.cookie_mismatch);
    if (q.error === "access_denied") {
      audit("SIGNIN_CANCELLED", { email: "unknown", aid: s.aid, connector: att.route });
      const loc = new URL(att.ru);
      loc.searchParams.set("error", "access_denied");
      if (att.st) loc.searchParams.set("state", att.st);
      loc.searchParams.set("iss", base);
      return void res.writeHead(302, { location: loc.toString(), "cache-control": "no-store" }).end();
    }
    if (q.error) {
      const ge = String(q.error).slice(0, 64);
      return reject(`google_error:${ge}`, `Google refused the sign-in (${esc(ge)}). Go back to Claude and click Connect again; if it repeats, check the Google Cloud app settings.`);
    }
    const cfg = googleCfg();
    if (!cfg) return html(res, 503, page("Sign-in unavailable", `<h1>Sign-in unavailable</h1><p>${NOT_CONFIGURED}</p>`));
    let t: Awaited<ReturnType<typeof googleToken>>;
    try {
      if (typeof q.code !== "string" || !q.code) throw new Error("no code");
      t = await googleToken(cfg, q.code, `${base}/oauth/google/callback`);
    } catch (e) {
      console.error("google token exchange failed:", (e as Error).name); // never the message: it could echo a response
      return reject("token_exchange_failed", CB_MSG.token_exchange_failed, {}, 502);
    }
    const email = t.idt.email.toLowerCase(), who = { sub: t.idt.sub, email: mask(email) };
    const revoke = async (reason: string) => { // best effort, not retried (LLD §9.3)
      let outcome = "ok";
      try { await googleRevoke(t.rt ?? t.at); } catch { outcome = "failed"; }
      audit("GOOGLE_GRANT_REVOKED", { reason, aid: s.aid, outcome });
    };
    if (t.idt.email_verified !== true) { await revoke("email_unverified"); return reject("email_unverified", CB_MSG.email_unverified, who, 403); }
    if (!cfg.allow.has(email)) {
      await revoke("email_not_allowed");
      return reject("email_not_allowed", `The Google account ${esc(email)} is not allowed to use this server. Go back to Claude, click Connect again and pick an allowed account.`, who, 403);
    }
    if (!scopeOk(att.route, att.sc, t.scope)) { await revoke("partial_scope"); return reject("partial_scope", CB_MSG.partial_scope, who, 403); }
    if (!t.rt) return reject("no_refresh_token", CB_MSG.no_refresh_token, who);
    const gk = rid();
    try { await setKey(`gcred:${gk}`, seal(cfg.key, `gcred:${gk}`, { rt: t.rt, sub: t.idt.sub, email, sc: att.sc, ts: nowS() }), FAMILY_MAX_AGE + 300); }
    catch (e) { console.error("credential store error:", (e as Error).message); return reject("store_unavailable", CB_MSG.store_unavailable, who, 503); }

    const code = sign({ typ: "code", jti: rid(), cid: att.cid, ru: att.ru, ch: att.ch, aud: resourceUrl(base, att.route), sc: att.sc, gk, exp: nowS() + 60 });
    audit("SIGNIN_COMPLETED", { ...who, aid: s.aid, connection: gk, connector: att.route, access: att.sc });
    const loc = new URL(att.ru);
    loc.searchParams.set("code", code);
    if (att.st) loc.searchParams.set("state", att.st);
    loc.searchParams.set("iss", base);
    return void res.writeHead(302, { location: loc.toString(), "cache-control": "no-store" }).end();
  }

  if (p === "token" && req.method === "POST") {
    store();
    const b = await body(req);
    const err = (d: string) => json(res, 400, { error: "invalid_grant", error_description: d });
    const issue = async (fam: { fid: string; aud: string; sc: string; cid: string; fat: number; gk?: string }) => {
      const jti = rid();
      return { jti, out: {
        access_token: sign({ typ: "access", aud: fam.aud, sc: fam.sc, fid: fam.fid, gk: fam.gk, exp: nowS() + ACCESS_TTL }),
        token_type: "Bearer", expires_in: ACCESS_TTL, scope: fam.sc,
        refresh_token: sign({ typ: "refresh", jti, ...fam, exp: Math.min(nowS() + REFRESH_TTL, fam.fat) }),
      } };
    };

    if (b.grant_type === "authorization_code") {
      const c = verify(b.code, "code");
      if (!c) return err("Code invalid or expired.");
      if (c.cid !== b.client_id || c.ru !== b.redirect_uri) return err("client_id/redirect_uri mismatch.");
      if (createHash("sha256").update(String(b.code_verifier ?? "")).digest("base64url") !== c.ch) return err("PKCE verification failed.");
      if (typeof c.gk !== "string" || !(await getKey(`gcred:${c.gk}`))) return err("Sign-in expired. Reconnect the connector."); // PRD 3.2
      const fam = { fid: rid(), aud: c.aud, sc: c.sc, cid: c.cid, fat: nowS() + FAMILY_MAX_AGE, gk: c.gk };
      // Family is written first, THEN the code is claimed. Whoever loses the claim revokes both families,
      // and the winner's family already exists at that point, so there is no window where it survives a replay.
      const t = await issue(fam);
      await setKey(`fam:${fam.fid}`, t.jti, REFRESH_TTL);
      if (!(await setKey(`code:${c.jti}`, fam.fid, 120, true))) {
        await delKey(`fam:${fam.fid}`);
        const first = await getKey(`code:${c.jti}`);
        if (first) await delKey(`fam:${first}`);
        console.error("auth code replay detected; issued family revoked");
        return err("Code already used.");
      }
      return json(res, 200, t.out);
    }

    if (b.grant_type === "refresh_token") {
      const r = verify(b.refresh_token, "refresh");
      if (!r) return err("Refresh token invalid or expired. Reconnect the connector.");
      if (r.fat <= nowS()) return err("Connection is older than 90 days. Reconnect the connector.");
      // FR1.2: re-check the allow-list before anything is issued or rotated
      const cfg = googleCfg();
      if (!cfg || !cfg.allow.size) throw new HttpError(503, "Sign-in is not available on this server right now. Try again later."); // FR3.2: retryable, nothing destroyed
      const gk = typeof r.gk === "string" ? r.gk : "", v = await readCred(cfg, gk);
      if (!v.rt) {
        const e = await goneEmail(cfg, gk);
        return err(e ? removedMsg(e) : "Sign-in expired. Reconnect the connector.");
      }
      if (!cfg.allow.has(v.email!.toLowerCase())) {
        await removeAccess(cfg, { gk, rt: v.rt, email: v.email!, trigger: "refresh", fid: r.fid }).catch((e) => console.error("access removal failed:", e.message));
        return err(removedMsg(v.email!));
      }
      if ((await incrKey(`famcnt:${r.fid}`, FAMILY_MAX_AGE)) > FAMILY_MAX_REFRESHES) {
        await delKey(`fam:${r.fid}`);
        return err("Too many refreshes. Reconnect the connector.");
      }
      const fam = { fid: r.fid, aud: r.aud, sc: r.sc, cid: r.cid, fat: r.fat, gk: r.gk };
      const t = await issue(fam);
      if (!(await casKey(`fam:${r.fid}`, r.jti, t.jti, REFRESH_TTL))) {
        // either the family is gone, or an OLD refresh token was presented: treat as theft, revoke the family
        if (await getKey(`fam:${r.fid}`)) {
          await delKey(`fam:${r.fid}`);
          console.error("refresh token reuse detected; family revoked");
        }
        return err("Refresh token was already used or revoked. Reconnect the connector.");
      }
      return json(res, 200, t.out);
    }
    return json(res, 400, { error: "unsupported_grant_type" });
  }

  return json(res, 404, { error: "not_found" });
}
