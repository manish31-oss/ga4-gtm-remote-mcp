import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { tools } from "./tools/index.js";

const READ_ACTIONS = new Set(["get", "list", "latest", "live", "lookup", "snippet", "getStatus", "entities"]);
const BLOCKED = (action: unknown) => ({ isError: true, content: [{ type: "text", text: `Action '${action}' is a write operation and is disabled on the read-only GTM connector. This connection was authorized read-only. To allow writes, remove and re-add the GTM connector in Claude and choose 'Read and write' on the login page.` }] });

/** write=false: non-read actions are rejected in code. The personal refresh token itself still has write scopes, so this is ONE lock, not two. */
export function gtmServer(write: boolean) {
  const server = new McpServer({ name: write ? "gtm (read+write)" : "gtm (read-only)", version: "1.0.0" });
  const orig = server.tool.bind(server) as any;
  (server as any).tool = (...a: any[]) => {
    const h = a.pop();
    a.push({ readOnlyHint: !write, destructiveHint: write }); // annotations slot, before the handler
    a.push(write ? h : async (args: any, extra: any) => (READ_ACTIONS.has(args?.action) ? h(args, extra) : BLOCKED(args?.action)));
    return orig(...a);
  };
  for (const t of tools) t(server, { env: { scopes: [] } });
  return server;
}
