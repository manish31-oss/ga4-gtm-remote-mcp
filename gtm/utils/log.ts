// stderr only: stdout must stay clean for MCP.
export const log = (...a: unknown[]): void => console.error(...a);
