// Unit checks for lib/google.ts and the store prefix. Run: npx tsx scripts/check-google.mts
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { als, credErr, gaAuth, googleCfg, googleScope, mask, open, removedMsg, scopeOk, seal, unavailableMsg } from "../lib/google.js";

const ok = (n: string) => console.log("PASS  " + n);

// seal / open
const k1 = randomBytes(32), k2 = randomBytes(32), v = { rt: "1//x", sub: "123", email: "a@b.co", sc: "read", ts: 1 };
const blob = seal(k1, "gcred:abc", v);
assert.deepEqual(open(k1, "gcred:abc", blob), v); ok("seal/open round-trip");
assert.ok(!blob.includes("1//x") && !Buffer.from(blob, "base64url").toString().includes("1//x")); ok("blob is ciphertext");
assert.equal(open(k2, "gcred:abc", blob), null); ok("wrong key -> null");
assert.equal(open(k1, "gcred:xyz", blob), null); ok("wrong AAD -> null");
const raw = Buffer.from(blob, "base64url"); raw[12] ^= 1;
assert.equal(open(k1, "gcred:abc", raw.toString("base64url")), null); ok("tampered tag -> null");
const raw2 = Buffer.from(blob, "base64url"); raw2[raw2.length - 1] ^= 1;
assert.equal(open(k1, "gcred:abc", raw2.toString("base64url")), null); ok("tampered ciphertext -> null");
assert.equal(open(k1, "gcred:abc", Buffer.from(blob, "base64url").subarray(0, 24).toString("base64url")), null); ok("truncated tag -> null");
assert.equal(open(k1, "gcred:abc", "garbage"), null); ok("garbage -> null");

// googleCfg
const KEY = randomBytes(32).toString("base64");
const cfg = (e: Record<string, string | undefined>) => {
  for (const n of ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "TOKEN_ENC_KEY", "ALLOWED_GOOGLE_EMAILS"]) delete process.env[n];
  Object.assign(process.env, Object.fromEntries(Object.entries(e).filter(([, x]) => x !== undefined)));
  return googleCfg();
};
const good = { GOOGLE_CLIENT_ID: "123-abc.apps.googleusercontent.com", GOOGLE_CLIENT_SECRET: "s", TOKEN_ENC_KEY: KEY };
const c = cfg({ ...good, ALLOWED_GOOGLE_EMAILS: " Alice@Example.com ,b@x.io,, not-an-email ,c@d" });
assert.ok(c); assert.deepEqual([...c.allow], ["alice@example.com", "b@x.io"]); ok("allow-list: lowercased, trimmed, bad entries dropped (AC-16)");
assert.equal(c.key.length, 32); ok("key decoded to 32 bytes");
assert.equal(cfg(good)?.allow.size, 0); ok("allow-list unset -> valid config, empty set (AC-15)");
assert.equal(cfg({ ...good, ALLOWED_GOOGLE_EMAILS: "" })?.allow.size, 0); ok("allow-list empty -> empty set");
assert.equal(cfg({ ...good, TOKEN_ENC_KEY: randomBytes(16).toString("base64") }), null); ok("16-byte key -> null (AC-33)");
assert.equal(cfg({ ...good, TOKEN_ENC_KEY: randomBytes(33).toString("base64") }), null); ok("33-byte key -> null");
assert.equal(cfg({ ...good, TOKEN_ENC_KEY: "!" + KEY.slice(1) }), null); ok("non-base64 key -> null");
assert.equal(cfg({ ...good, TOKEN_ENC_KEY: undefined }), null); ok("missing key -> null");
assert.equal(cfg({ ...good, GOOGLE_CLIENT_ID: "123-abc" }), null); ok("client id without Google suffix -> null");
assert.equal(cfg({ ...good, GOOGLE_CLIENT_ID: ".apps.googleusercontent.com" }), null); ok("bare suffix client id -> null");
assert.equal(cfg({ ...good, GOOGLE_CLIENT_SECRET: "" }), null); ok("empty secret -> null");

// mask
assert.equal(mask("alice@example.com"), "a***@example.com"); ok("mask");
assert.equal(mask(undefined), "unknown"); assert.equal(mask("nope"), "unknown"); assert.equal(mask("@x.io"), "unknown"); ok("mask of missing/bad email -> unknown");

// scope string per connection type (PRD 2.1, AC-06) and the D10 granted-scope check
const G = "https://www.googleapis.com/auth/";
assert.equal(googleScope("ga", "read"), `openid email ${G}analytics.readonly`); ok("scope: GA");
assert.equal(googleScope("gtm", "read"), `openid email ${G}tagmanager.readonly`); ok("scope: GTM read-only");
const W = ["readonly", "edit.containers", "edit.containerversions", "publish", "delete.containers", "manage.accounts", "manage.users"].map((x) => `${G}tagmanager.${x}`);
assert.equal(googleScope("gtm", "write"), "openid email " + W.join(" ")); ok("scope: GTM read and write (7 scopes)");
const idScopes = ["openid", `${G}userinfo.email`];
assert.ok(scopeOk("gtm", "write", [...idScopes, ...W])); ok("D10: all data scopes granted (email returned as userinfo.email) -> ok");
assert.ok(!scopeOk("gtm", "write", [...idScopes, ...W.slice(1)])); ok("D10: one GTM scope unticked -> rejected");
assert.ok(!scopeOk("ga", "read", idScopes)); ok("D10: GA data scope missing -> rejected");

// store prefix per environment (LLD D9, AC-22 format)
const prefix = (env?: string) => spawnSync(process.execPath, ["--import", "tsx", "-e", 'import("./lib/store.ts").then((m) => process.stdout.write(m.P))'],
  { env: { ...process.env, VERCEL_ENV: env ?? "" }, encoding: "utf8" }).stdout;
assert.equal(prefix("preview"), "stg:"); assert.equal(prefix("production"), "prd:"); assert.equal(prefix(), "dev:"); assert.equal(prefix("development"), "dev:");
ok("store prefix: preview stg:, production prd:, else dev:");

// credErr copy (AC-29, AC-30); the REJECTED audit line goes to stdout here
als.run({ route: "gtm", email: "a@b.co" }, () => {
  assert.equal(credErr({ response: { data: { error: "invalid_grant" } } }, "t"), "Google rejected the stored sign-in for a@b.co; it was revoked or has expired. Remove and re-add the GTM connector in Claude to sign in again.");
  assert.equal(credErr({ code: 403 }, "t"), "The Google account a@b.co has no access to this container, or this connection's access level does not allow the action. Check the ID, or reconnect with an account and access level that allow it.");
  assert.equal(credErr({ code: 500 }, "t"), null);
}); ok("credErr: invalid_grant -> REJECTED copy, 403 -> NO_ACCESS copy, 500 -> null (AC-29, AC-30)");

// removed / unavailable credential states (FR1.4, FR3.2): the tool's auth call throws the exact copy
process.env.GOOGLE_CLIENT_ID = good.GOOGLE_CLIENT_ID; process.env.GOOGLE_CLIENT_SECRET = "s"; process.env.TOKEN_ENC_KEY = KEY;
const thrown = (c: object) => als.run({ route: "ga", ...c } as any, () => { try { gaAuth(); } catch (e) { return (e as Error).message; } return ""; });
assert.equal(thrown({ reason: "removed", email: "a@b.co" }), "The Google account a@b.co is no longer allowed on this server. Ask the server owner to add it back, then remove and re-add the connector.");
assert.equal(thrown({ reason: "removed", email: "a@b.co" }), removedMsg("a@b.co"));
assert.equal(thrown({ reason: "unavailable" }), unavailableMsg); assert.match(thrown({ reason: "missing" }), /^This connection's Google sign-in is missing or unreadable/);
ok("client(): removed and unavailable states throw their own copy; missing keeps the reconnect copy (FR1.4, FR3.2)");

console.log("all checks passed");
