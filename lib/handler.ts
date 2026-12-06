import type { IncomingMessage, ServerResponse } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { gaServer } from "../ga/server.js";
import { gtmServer } from "../gtm/server.js";
import { bearer, challenge } from "./oauth.js";
import { hostOk, limited, originOk, readBody, HttpError } from "./guard.js";
import { als, googleCfg, open, type Ctx } from "./google.js";
import { getKey } from "./store.js";

/** Build the server for this route. For GTM, the scope the human granted at login decides whether write actions exist. */
const routes: Record<string, (scope: string) => McpServer> = {
  ga: (scope) => gaServer(scope === "write"),
  gtm: (scope) => gtmServer(scope === "write"),
};

const deny = (res: ServerResponse, code: number, msg: string) => {
  res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify({ error: msg }));
};

export async function handle(req: IncomingMessage, res: ServerResponse, route: string) {
  if (!hostOk(req.headers.host)) return deny(res, 403, "Host not allowed");
  if (!originOk(req.headers.origin as string | undefined)) return deny(res, 403, "Origin not allowed");
  const build = Object.hasOwn(routes, route) ? routes[route] : undefined; // no prototype keys (__proto__, constructor)
  if (!build) return deny(res, 404, "Not found");
  let tok: { sc: string; gk?: string; fid?: string } | null;
  try { tok = await bearer(req, route); }
  catch (e) { console.error("auth check failed:", (e as Error).message); return deny(res, 503, "Auth temporarily unavailable"); }
  if (!tok) {
    res.setHeader("www-authenticate", challenge(req, route));
    return deny(res, 401, "Authorization required");
  }
  if (await limited(`mcp:${route}`, 60)) return deny(res, 429, "Rate limit: 60 requests/minute");
  if (req.method !== "POST") return deny(res, 405, "Use POST (stateless Streamable HTTP)");

  let body: unknown;
  try { body = JSON.parse((await readBody(req, 262_144)) || "null"); }
  catch (e) { return e instanceof HttpError ? deny(res, e.status, e.message) : deny(res, 400, "Invalid JSON"); }

  // This connection's Google credential (LLD §5.5). tools/list works without it; tool calls get the reconnect error.
  const ctx: Ctx = { route, gk: tok.gk, reason: "missing" }; // connection = gk, as in SIGNIN_COMPLETED (review R2)
  const cfg = googleCfg();
  const blob = tok.gk ? await getKey(`gcred:${tok.gk}`).catch(() => null) : null;
  const v = blob && cfg ? open(cfg.key, `gcred:${tok.gk}`, blob) : null;
  if (typeof v?.rt === "string") { ctx.rt = v.rt; ctx.email = v.email; delete ctx.reason; }
  else if (blob && cfg) ctx.reason = "decrypt_failed"; // no config = missing (review R5)

  await als.run(ctx, async () => {
    const server = build(tok.sc); // fresh server per request = stateless
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on("close", () => { transport.close(); server.close(); });
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  });
}
