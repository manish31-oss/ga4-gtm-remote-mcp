import type { IncomingMessage, ServerResponse } from "node:http";
import { handle } from "../lib/handler.js";

// vercel.json rewrites /mcp/:route to this function.
export default async function (req: IncomingMessage, res: ServerResponse) {
  await handle(req, res, new URL(req.url ?? "", "http://x").searchParams.get("route") ?? "");
}
