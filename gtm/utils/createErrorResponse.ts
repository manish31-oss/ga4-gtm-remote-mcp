import { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { log } from "./log";
import { credErr, mask } from "../../lib/google";

export function createErrorResponse(
  message: string,
  error?: any,
): CallToolResult {
  // Credential, 401/invalid_grant and 403 failures: the PRD Epic 4 copy, verbatim.
  let detailedMessage = credErr(error, message);

  if (detailedMessage === null) {
    if (error?.code) {
      const messages = (error?.errors || []).map(
        (item: { message?: string }) => item?.message,
      );

      detailedMessage = `${message}: Google API Error ${error.code} - ${messages.join(". ")}`;
    } else if (error instanceof Error) {
      detailedMessage = `${message}: ${error.message}`;
    } else {
      detailedMessage = `${message}: ${String(error)}`;
    }
  }

  log("MCP Tool Error:", detailedMessage.replace(/[^\s@`<>]{1,64}@[^\s@`<>]{1,253}\.[a-z]{2,}/gi, (m) => mask(m))); // stderr; emails masked (PRD Audit Log)

  return {
    isError: true,
    content: [{ type: "text", text: detailedMessage }],
  };
}
