import type { IncomingMessage, ServerResponse } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { gaServer } from "../ga/server.js";
import { gtmServer } from "../gtm/server.js";
import { bearer, challenge } from "./oauth.js";
import { hostOk, limited, originOk, readBody, HttpError } from "./guard.js";
import { als, googleCfg, type Ctx } from "./google.js";
import { goneEmail, readCred, removeAccess } from "./allow.js";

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
  const c = cfg && tok.gk ? await readCred(cfg, tok.gk).catch(() => ({ found: false } as { found: boolean; rt?: string; email?: string })) : { found: false };
  if (c.rt) { ctx.rt = c.rt; ctx.email = c.email; delete ctx.reason; }
  else if (c.found) ctx.reason = "decrypt_failed"; // no config = missing (review R5)
  else if (cfg) { const gone = await goneEmail(cfg, tok.gk).catch(() => null); if (gone) { ctx.reason = "removed"; ctx.logged = true; ctx.email = gone; } } // swept earlier (FR2.2)
  if (!cfg && tok.gk) ctx.reason = "unavailable";               // FR3.2: invalid config denies with the temporary copy, as refresh answers 503
  // FR1.1: a non-allowed email never keeps its refresh token in ctx, on ANY method, so a future resource or prompt that calls gaAuth() cannot fail open.
  // tools/list works because it never uses rt. Only a tools/call removes (a JSON-RPC batch counts if any element is one).
  if (ctx.rt && cfg && !cfg.allow.has(String(ctx.email).toLowerCase())) {
    const { rt, email } = ctx;
    delete ctx.rt;
    if (!cfg.allow.size) ctx.reason = "unavailable";            // FR3.2: deny with the temporary copy, never revoke or delete
    else {
      ctx.reason = "removed";
      if (([] as any[]).concat(body).some((m) => m?.method === "tools/call")) {
        ctx.logged = true;
        await removeAccess(cfg, { gk: tok.gk!, rt: rt!, email: String(email), trigger: "tool_call", fid: tok.fid }).catch((e) => console.error("access removal failed:", e.message));
      }
    }
  }

  await als.run(ctx, async () => {
    const server = build(tok.sc); // fresh server per request = stateless
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on("close", () => { transport.close(); server.close(); });
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  });
}
