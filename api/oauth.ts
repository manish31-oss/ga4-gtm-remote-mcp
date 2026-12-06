import type { IncomingMessage, ServerResponse } from "node:http";
import { oauthHandle } from "../lib/oauth.js";

export default async function (req: IncomingMessage, res: ServerResponse) {
  const q = new URL(req.url ?? "", "http://x").searchParams;
  await oauthHandle(req, res, q.get("p") ?? "", q.get("route") ?? "");
}
