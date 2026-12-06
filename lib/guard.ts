import type { IncomingMessage } from "node:http";
import { incrKey } from "./store.js";

export const hostOk = (host = "") => {
  if (!/^[a-z0-9.-]+(:\d{1,5})?$/i.test(host)) return false; // rejects '@', spaces, etc.
  const h = host.split(":")[0].toLowerCase();
  const extra = (process.env.ALLOWED_HOSTS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return h === "localhost" || h === "127.0.0.1" || h.endsWith(".vercel.app") || extra.includes(h);
};
export const originOk = (o?: string) => !o || /^https:\/\/([a-z0-9-]+\.)?(claude\.ai|claude\.com)$/.test(o);

// On Vercel x-real-ip is set by the platform (client-supplied copies are overwritten). Never trust x-forwarded-for.
export const clientIp = (req: IncomingMessage) =>
  String(req.headers["x-real-ip"] ?? req.socket.remoteAddress ?? "?").trim();

// Shared counter via the store when Upstash is configured; otherwise per-instance memory (dev, or degraded).
export async function limited(key: string, max: number, windowSec = 60) {
  try { return (await incrKey(`rl:${key}`, windowSec)) > max; }
  catch (e) { console.error("rate limit store error:", (e as Error).message); return false; }
}

export class HttpError extends Error { constructor(public status: number, msg: string) { super(msg); } }

export async function readBody(req: IncomingMessage, max = 65_536): Promise<string> {
  const chunks: Buffer[] = []; let n = 0;
  for await (const c of req) {
    n += (c as Buffer).length;
    if (n > max) throw new HttpError(413, "Request body too large");
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks).toString();
}
