import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { OAuth2Client } from "google-auth-library";

// ---- Google sign-in: scopes, config, sealed credentials, audit (LLD §3.3, §4, §5.2, §5.6) ----
const G = "https://www.googleapis.com/auth/";
export const SCOPE_SETS: Record<string, readonly string[]> = {
  "ga:read": [G + "analytics.readonly"],
  "ga:write": [G + "analytics.readonly", G + "analytics.edit"],
  "gtm:read": [G + "tagmanager.readonly"],
  "gtm:write": ["readonly", "edit.containers", "edit.containerversions", "publish", "delete.containers", "manage.accounts", "manage.users"].map((s) => G + "tagmanager." + s),
}; // requested with "openid email"; only these URLs are checked against the granted scope (D10)

/** The scope string sent to Google for a connection type (PRD 2.1). */
export const googleScope = (route: string, sc: string) => ["openid", "email", ...SCOPE_SETS[`${route}:${sc}`]].join(" ");
/** D10: every data scope of the connection type must be granted. Identity scopes are not compared. */
export const scopeOk = (route: string, sc: string, granted: string[]) => SCOPE_SETS[`${route}:${sc}`].every((s) => granted.includes(s));
/** D11: Google endpoint overrides for local mocks only; ignored on Vercel. */
export const gUrl = (name: string, def: string) => (!process.env.VERCEL && process.env[name]) || def;

const form = (b: Record<string, string>) => ({
  method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(b), signal: AbortSignal.timeout(10_000),
});
/**
 * Exchange Google's code (D4). The id_token comes straight from Google over TLS, so its signature is not
 * verified, but iss and aud are (review F6). Throws on any failure; the caller never logs the error text.
 */
export async function googleToken(cfg: { id: string; secret: string }, code: string, redirectUri: string) {
  const r = await fetch(gUrl("GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token"),
    form({ code, client_id: cfg.id, client_secret: cfg.secret, redirect_uri: redirectUri, grant_type: "authorization_code" }));
  if (!r.ok) throw new Error(`token endpoint HTTP ${r.status}`);
  const j = (await r.json()) as Record<string, unknown>;
  const idt = JSON.parse(Buffer.from(String(j.id_token ?? "").split(".")[1] ?? "", "base64url").toString() || "null");
  if (typeof j.access_token !== "string" || !idt || !["https://accounts.google.com", "accounts.google.com"].includes(idt.iss) || idt.aud !== cfg.id
    || typeof idt.sub !== "string" || typeof idt.email !== "string") throw new Error("token response rejected");
  return {
    at: j.access_token, rt: typeof j.refresh_token === "string" && j.refresh_token ? j.refresh_token : undefined,
    scope: String(j.scope ?? "").split(" ").filter(Boolean),
    idt: idt as { sub: string; email: string; email_verified?: unknown },
  };
}
export async function googleRevoke(token: string) {
  const r = await fetch(gUrl("GOOGLE_REVOKE_URL", "https://oauth2.googleapis.com/revoke"), form({ token }));
  if (!r.ok) throw new Error(`revoke HTTP ${r.status}`);
}

const EMAIL =/^[^@\s,]+@[^@\s,]+\.[^@\s,]+$/;
/** Read on every call so a missing var never crashes the function. null = not configured (PRD 6.1). */
export function googleCfg() {
  const { GOOGLE_CLIENT_ID: id = "", GOOGLE_CLIENT_SECRET: secret = "", TOKEN_ENC_KEY: k = "", ALLOWED_GOOGLE_EMAILS: a = "" } = process.env;
  const key = Buffer.from(k, "base64");
  // round-trip rejects non-base64 input that Buffer.from would silently skip
  if (!id.endsWith(".apps.googleusercontent.com") || id.length <= 27 || !secret || key.length !== 32 || key.toString("base64") !== k) return null;
  const allow = new Set(a.split(",").map((s) => s.trim().toLowerCase()).filter((s) => EMAIL.test(s))); // empty set = reject all (PRD 2.8)
  return { id, secret, key, allow };
}

/** AES-256-GCM, base64url(iv[12] ‖ tag[16] ‖ ciphertext). AAD = the store key name, so blobs can't be swapped between keys (D6). */
export function seal(key: Buffer, aad: string, obj: object): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv).setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(JSON.stringify(obj)), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url");
}
export function open(key: Buffer, aad: string, blob: string): any | null {
  try {
    const b = Buffer.from(blob, "base64url");
    const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12), { authTagLength: 16 }).setAAD(Buffer.from(aad));
    d.setAuthTag(b.subarray(12, 28));
    return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString());
  } catch { return null; }
}

/** One JSON line per audit event. Callers pass only ids, masked emails and reasons, never tokens or codes (AC-21, AC-39). */
export const audit = (action: string, fields: Record<string, unknown> = {}) =>
  console.log(JSON.stringify({ audit: action, at: new Date().toISOString(), env: ({ preview: "staging", production: "production" } as Record<string, string>)[process.env.VERCEL_ENV ?? ""] ?? "dev", ...fields }));
export const mask = (email?: string) => {
  const i = email?.lastIndexOf("@") ?? -1;
  return email && i > 0 ? `${email[0]}***@${email.slice(i + 1)}` : "unknown";
};

// ---- Per-request Google credential (LLD D7, D8, §5.2). GOOGLE_REFRESH_TOKEN / GOOGLE_GA_CREDS_JSON are never read (PRD 6.4). ----
export type Ctx = { route: string; gk?: string; rt?: string; email?: string; reason?: "missing" | "decrypt_failed" | "removed" | "unavailable"; logged?: boolean };
export const als = new AsyncLocalStorage<Ctx>();
export class CredError extends Error {}
const con = (c?: Ctx) => (c?.route === "ga" ? "GA" : "GTM");
const MISSING = (c?: Ctx) => `This connection's Google sign-in is missing or unreadable. Remove and re-add the ${con(c)} connector in Claude to sign in again.`;

/** FR1.4 copy. The email is shown unmasked: the user's own client displays it, as the sign-in rejection already does (oauth.ts). */
export const removedMsg = (email: string) => `The Google account ${email} is no longer allowed on this server. Ask the server owner to add it back, then remove and re-add the connector.`;
export const unavailableMsg = "Access checks are unavailable on this server right now. Try again later."; // FR3.2 state

/** The connection's own Google client. Called with no arguments by the GA and GTM tool code. */
function client() {
  const c = als.getStore(), cfg = googleCfg();
  if (!c?.rt || !cfg) throw new CredError(c?.reason === "removed" ? removedMsg(String(c.email)) : c?.reason === "unavailable" ? unavailableMsg : MISSING(c));
  const o = new OAuth2Client(cfg.id, cfg.secret);
  o.setCredentials({ refresh_token: c.rt });
  return o;
}
export const gaAuth = client;
export const gtmAuth = client;

/**
 * PRD Epic 4 copy for credential and access failures, or null when the error is something else.
 * Logs GOOGLE_CREDENTIAL_REJECTED at most once per request (review F7).
 */
export function credErr(e: any, tool: string): string | null {
  const c = als.getStore();
  const status = Number(e?.status ?? e?.response?.status ?? e?.code);
  const grant = /invalid_grant/.test(String(e?.message)) || e?.response?.data?.error === "invalid_grant";
  let reason: string, msg: string;
  if (e instanceof CredError) { reason = c?.reason ?? "missing"; msg = e.message; }
  else if (grant || status === 401) {
    reason = grant ? "invalid_grant" : "unauthorized";
    msg = `Google rejected the stored sign-in for ${c?.email ?? "this account"}; it was revoked or has expired. Remove and re-add the ${con(c)} connector in Claude to sign in again.`;
  } else if (status === 403)
    return `The Google account ${c?.email ?? "of this connection"} has no access to this ${c?.route === "ga" ? "property" : "container"}, or this connection's access level does not allow the action. Check the ID, or reconnect with an account and access level that allow it.`;
  else return null;
  if (c && !c.logged) { c.logged = true; audit("GOOGLE_CREDENTIAL_REJECTED", { reason, connection: c.gk, connector: c.route, tool }); }
  return msg;
}

export const googleErr = (what: string, e: any) =>
  credErr(e, what) ?? `${what} failed: ${e?.errors?.[0]?.message ?? e?.message ?? e}. Check the arguments and retry.`;

export const fail = (text: string) => ({ isError: true as const, content: [{ type: "text" as const, text }] });
export const ok = (data: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }] });
