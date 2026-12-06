/**
 * Tiny key-value store for state that must be shared and durable: refresh-token families,
 * single-use auth codes, rate-limit counters.
 * Production: Upstash Redis over REST (UPSTASH_REDIS_REST_URL/_TOKEN, or KV_REST_API_URL/_TOKEN from the Vercel integration).
 * Local dev: in-memory. On Vercel without Upstash, callers that need it fail closed.
 */
// Vercel's Upstash integration names them KV_REST_API_*; plain Upstash setups use UPSTASH_REDIS_REST_*.
const URL_ = process.env.UPSTASH_REDIS_REST_URL ?? process.env.KV_REST_API_URL;
const TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN ?? process.env.KV_REST_API_TOKEN;
export const storeConfigured = !!(URL_ && TOKEN);
const canUseMemory = !process.env.VERCEL;
/** Environment key prefix: staging and production share one Upstash database (LLD D9). */
export const P = ({ preview: "stg:", production: "prd:" } as Record<string, string>)[process.env.VERCEL_ENV ?? ""] ?? "dev:";

async function redis(cmd: (string | number)[]): Promise<any> {
  const r = await fetch(URL_!, {
    method: "POST",
    headers: { authorization: `Bearer ${TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify(cmd),
    signal: AbortSignal.timeout(3000),
  });
  if (!r.ok) throw new Error(`store HTTP ${r.status}`);
  const j = (await r.json()) as { result?: unknown; error?: string };
  if (j.error) throw new Error(`store error: ${j.error}`);
  return j.result;
}

// ---- in-memory fallback (dev only) ----
const mem = new Map<string, { v: string; exp: number }>();
const live = (k: string) => { const e = mem.get(k); if (e && e.exp > Date.now()) return e; mem.delete(k); return undefined; };

export function requireStore() {
  if (!storeConfigured && !canUseMemory) throw new Error("Upstash store env vars are not set (KV_REST_API_URL/KV_REST_API_TOKEN or UPSTASH_REDIS_REST_URL/UPSTASH_REDIS_REST_TOKEN)");
}

/** SET key val EX ttl [NX]. Returns false if NX and the key already existed. */
export async function setKey(k: string, v: string, ttl: number, nx = false): Promise<boolean> {
  k = P + k;
  requireStore();
  if (storeConfigured) return (await redis(nx ? ["SET", k, v, "EX", ttl, "NX"] : ["SET", k, v, "EX", ttl])) === "OK";
  if (nx && live(k)) return false;
  mem.set(k, { v, exp: Date.now() + ttl * 1000 });
  return true;
}

export async function getKey(k: string): Promise<string | null> {
  k = P + k;
  requireStore();
  if (storeConfigured) return (await redis(["GET", k])) ?? null;
  return live(k)?.v ?? null;
}

export async function delKey(k: string): Promise<void> {
  k = P + k;
  requireStore();
  if (storeConfigured) await redis(["DEL", k]);
  else mem.delete(k);
}

/** Keys (env prefix stripped) that start with `prefix`. SCAN may repeat a key and may miss keys changed mid-scan, so callers must be idempotent.
 * ponytail: O(keys in the shared database); switch to an index set if the database grows past ~100k keys. */
export async function scanKeys(prefix: string): Promise<string[]> {
  requireStore();
  const out = new Set<string>();
  if (!storeConfigured) { for (const k of mem.keys()) if (k.startsWith(P + prefix) && live(k)) out.add(k.slice(P.length)); return [...out]; }
  let cur = "0";
  for (let i = 0; i < 1000; i++) { // hard stop: a runaway cursor must not loop forever
    const [next, ks] = (await redis(["SCAN", cur, "MATCH", P + prefix + "*", "COUNT", 500])) as [string, string[]];
    for (const k of ks) if (k.startsWith(P + prefix)) out.add(k.slice(P.length)); // re-check: never return another environment's key
    cur = String(next);
    if (cur === "0") return [...out];
  }
  throw new Error("scan did not finish");
}

const CAS = "if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3]) return 1 else return 0 end";
/** Atomically replace k's value old -> neu. Returns false if the current value is not `old`. */
export async function casKey(k: string, old: string, neu: string, ttl: number): Promise<boolean> {
  k = P + k;
  requireStore();
  if (storeConfigured) return Number(await redis(["EVAL", CAS, 1, k, old, neu, ttl])) === 1;
  if (live(k)?.v !== old) return false;
  mem.set(k, { v: neu, exp: Date.now() + ttl * 1000 });
  return true;
}

/** INCR with a window TTL. Returns the new count. */
// INCR and set the expiry in ONE atomic call; also re-arms a counter that somehow lost its TTL, so it can never stick forever.
const INCR_TTL = "local n = redis.call('INCR', KEYS[1]) if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end return n";
export async function incrKey(k: string, windowSec: number): Promise<number> {
  k = P + k;
  if (storeConfigured) return Number(await redis(["EVAL", INCR_TTL, 1, k, windowSec]));
  const e = live(k);
  const n = (e ? Number(e.v) : 0) + 1;
  mem.set(k, { v: String(n), exp: e?.exp ?? Date.now() + windowSec * 1000 });
  return n;
}
