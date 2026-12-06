import { createServer } from "node:http";
import { handle } from "./handler.js";
import { oauthHandle } from "./oauth.js";
import { sweepHandle } from "./allow.js";

const port = Number(process.env.PORT ?? 8799);
createServer(async (req, res) => {
  const path = (req.url ?? "").split("?")[0];
  try {
    let m: RegExpExecArray | null;
    if ((m = /^\/mcp\/([a-z-]+)$/.exec(path))) return await handle(req, res, m[1]);
    if ((m = /^\/\.well-known\/oauth-protected-resource\/mcp\/([a-z-]+)$/.exec(path))) return await oauthHandle(req, res, "prm", m[1]);
    if (path === "/.well-known/oauth-authorization-server") return await oauthHandle(req, res, "as", "");
    if (path === "/oauth/google/callback") return await oauthHandle(req, res, "gcb", ""); // mirrors the vercel.json rewrite
    if (path === "/api/sweep") return await sweepHandle(req, res);
    if ((m = /^\/oauth\/([a-z]+)$/.exec(path))) return await oauthHandle(req, res, m[1], "");
    res.writeHead(404).end();
  } catch (e) { console.error(e); if (!res.headersSent) res.writeHead(500).end(); }
}).listen(port, "127.0.0.1", () => console.error(`dev server on 127.0.0.1:${port}`));
