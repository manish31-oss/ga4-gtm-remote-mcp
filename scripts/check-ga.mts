// Unit checks for the GA tools with Google stubbed. Run: npx tsx scripts/check-ga.mts
// Every Google call (typed clients and the raw REST tools) ends in OAuth2Client.prototype.request, which is replaced here:
// no token refresh, no network. Path ids (property/parent/name) are on the recorded url; params holds query params only.
import assert from "node:assert/strict";
import { OAuth2Client } from "google-auth-library";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { als, googleScope, scopeOk } from "../lib/google.js";
import { gaServer } from "../ga/server.js";

type Rec = { url: string; method: string; params?: any; data?: any };
const calls: Rec[] = [];
let reply: (r: Rec) => unknown = () => ({});
const setReply = (f: typeof reply) => { reply = f; };
(OAuth2Client.prototype as any).request = async (o: any) => {
  const r: Rec = { url: String(o.url), method: o.method ?? "GET", params: o.params, data: o.data };
  calls.push(r);
  const d = reply(r);
  if (d instanceof Error) throw d;
  return { data: d, status: 200 };
};
Object.assign(process.env, { GOOGLE_CLIENT_ID: "1-check.apps.googleusercontent.com", GOOGLE_CLIENT_SECRET: "s", TOKEN_ENC_KEY: Buffer.alloc(32, 7).toString("base64") }); // client() needs a configured Google app
const pass = (n: string) => console.log("PASS  " + n);
const ctx = { route: "ga", rt: "x", gk: "gk1", email: "t@x.io" };

/** Connect an in-memory MCP client to gaServer(write) and run f inside the per-request credential context. */
async function withGa<T>(write: boolean, f: (c: Client) => Promise<T>) {
  return als.run({ ...ctx }, async () => {
    const s = gaServer(write), c = new Client({ name: "check", version: "1.0.0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([s.connect(a), c.connect(b)]);
    try { return await f(c); } finally { await c.close(); await s.close(); }
  });
}
const call = (c: Client, name: string, args: object) => c.callTool({ name, arguments: args }) as Promise<{ isError?: boolean; content: { text: string }[] }>;

const READ = ["get_account_summaries", "get_property_details", "list_google_ads_links", "list_key_events", "get_custom_dimensions_and_metrics", "run_report", "run_realtime_report", "get_metadata", "check_compatibility", "run_pivot_report", "batch_run_reports", "run_funnel_report", "get_property_quotas_snapshot", "run_access_report", "list_data_streams", "list_firebase_links", "list_bigquery_links", "list_audiences", "list_channel_groups", "list_calculated_metrics", "list_annotations", "get_enhanced_measurement_settings", "get_data_retention_settings"];

// ---- scopes (FR1.2, AC-2, AC-3, FR1.4)
const G = "https://www.googleapis.com/auth/";
assert.equal(googleScope("ga", "read"), `openid email ${G}analytics.readonly`); pass("ga:read scope string unchanged");
assert.equal(googleScope("ga", "write"), `openid email ${G}analytics.readonly ${G}analytics.edit`); pass("ga:write scope string = readonly + edit");
assert.ok(scopeOk("ga", "read", [G + "analytics.readonly"]));
assert.ok(scopeOk("ga", "write", [G + "analytics.readonly", G + "analytics.edit", "openid"]));
assert.ok(!scopeOk("ga", "write", [G + "analytics.readonly"])); assert.ok(!scopeOk("ga", "write", [G + "analytics.edit"])); pass("ga:write needs both scopes (partial grant rejected)");

// ---- registry and server name (AC-5, AC-6, FR4.2)
await withGa(false, async (c) => {
  assert.equal(c.getServerVersion()?.name, "ga (read-only)");
  assert.deepEqual((await c.listTools()).tools.map((t) => t.name).sort(), [...READ].sort()); pass("read-only: server name and tool names");
});
await withGa(true, async (c) => {
  assert.equal(c.getServerVersion()?.name, "ga (read+write)");
  for (const n of READ) assert.ok((await c.listTools()).tools.some((t) => t.name === n)); pass("read+write: server name and read tools");
});


const json = (x: unknown) => JSON.parse(JSON.stringify(x));
const q = (c: Client, name: string, args: object) => { calls.length = 0; return call(c, name, args); };
await withGa(false, async (c) => {
  // ---- run_report (AC-8, AC-9): old call = frozen body; new arguments appear only when passed
  const old = { property_id: "123", date_ranges: [{ start_date: "7daysAgo", end_date: "today" }], dimensions: ["date"], metrics: ["sessions"] };
  await q(c, "run_report", old);
  assert.ok(calls[0].url.endsWith("/v1beta/properties/123:runReport") && calls[0].method === "POST");
  assert.deepEqual(json(calls[0].data), { dateRanges: [{ startDate: "7daysAgo", endDate: "today" }], dimensions: [{ name: "date" }], metrics: [{ name: "sessions" }], limit: "100", offset: "0" });
  pass("run_report old arguments: body identical to the previous one");
  await q(c, "run_report", { ...old, metric_aggregations: ["TOTAL"], keep_empty_rows: true, return_property_quota: true, currency_code: "USD" });
  assert.deepEqual(json(calls[0].data).metricAggregations, ["TOTAL"]);
  assert.equal(calls[0].data.keepEmptyRows, true); assert.equal(calls[0].data.returnPropertyQuota, true); assert.equal(calls[0].data.currencyCode, "USD");
  pass("run_report new arguments reach the body");

  // ---- run_realtime_report (AC-10)
  await q(c, "run_realtime_report", { property_id: "123", metrics: ["activeUsers"] });
  assert.deepEqual(json(calls[0].data), { dimensions: [], metrics: [{ name: "activeUsers" }], limit: "100" });
  pass("run_realtime_report old arguments: body identical to the previous one");
  const f = { filter: { fieldName: "country", stringFilter: { value: "India" } } };
  await q(c, "run_realtime_report", { property_id: "123", dimensions: ["country"], metrics: ["activeUsers"], dimension_filter: f, minute_ranges: [{ start_minutes_ago: 9, end_minutes_ago: 0, name: "last10" }], order_bys: [{ desc: true, metric: { metricName: "activeUsers" } }] });
  assert.deepEqual(json(calls[0].data.dimensionFilter), f); assert.deepEqual(json(calls[0].data.minuteRanges), [{ startMinutesAgo: 9, endMinutesAgo: 0, name: "last10" }]);
  assert.equal(calls[0].data.orderBys.length, 1); pass("run_realtime_report filter, minute range and order reach the body");

  // ---- paging (AC-11, FR2.5)
  await q(c, "get_account_summaries", {});
  assert.ok(calls[0].url.endsWith("/accountSummaries") && calls[0].params.pageSize === 200 && calls[0].params.pageToken === undefined);
  await q(c, "get_account_summaries", { page_token: "T1" });
  assert.equal(calls[0].params.pageToken, "T1"); pass("get_account_summaries: old request unchanged, page_token sent");
  await q(c, "list_key_events", { property_id: "123", page_size: 10, page_token: "T2" });
  assert.ok(calls[0].url.includes("/properties/123/keyEvents") && calls[0].params.pageSize === 10 && calls[0].params.pageToken === "T2");
  await q(c, "list_google_ads_links", { property_id: "123", page_token: "T3" });
  assert.ok(calls[0].url.includes("/properties/123/googleAdsLinks") && calls[0].params.pageToken === "T3"); pass("list_key_events and list_google_ads_links page");

  // ---- get_custom_dimensions_and_metrics (FR2.7, AC-21)
  await q(c, "get_custom_dimensions_and_metrics", { property_id: "123" });
  assert.equal(calls.length, 2); assert.ok(calls.every((x) => x.params.pageSize === 200)); pass("custom dimensions and metrics request pageSize 200");

  // ---- get_metadata (FR2.8, AC-22)
  const meta = { name: "properties/123/metadata", dimensions: [{ apiName: "date", uiName: "Date" }, { apiName: "customEvent:plan", uiName: "Plan", customDefinition: true }], metrics: [{ apiName: "sessions", uiName: "Sessions" }, { apiName: "customEvent:n", uiName: "N", customDefinition: true }] };
  setReply(() => meta);
  const txt = async (a: object) => JSON.parse((await q(c, "get_metadata", { property_id: "123", ...a })).content[0].text);
  assert.deepEqual(await txt({}), meta);
  assert.ok(calls[0].url.endsWith("/v1beta/properties/123/metadata"));
  assert.deepEqual((await txt({ search: "SESS" })).metrics.map((x: any) => x.apiName), ["sessions"]);
  assert.deepEqual((await txt({ search: "SESS" })).dimensions, []);
  const co = await txt({ custom_only: true }); assert.deepEqual([co.dimensions.length, co.metrics.length], [1, 1]);
  pass("get_metadata: unfiltered = Google's response; search and custom_only filter");
  setReply(() => ({}));

  // ---- check_compatibility
  await q(c, "check_compatibility", { property_id: "123", dimensions: ["date"], metrics: ["sessions"], compatibility_filter: "COMPATIBLE" });
  assert.ok(calls[0].url.endsWith("/v1beta/properties/123:checkCompatibility"));
  assert.deepEqual(json(calls[0].data), { dimensions: [{ name: "date" }], metrics: [{ name: "sessions" }], compatibilityFilter: "COMPATIBLE" });
  pass("check_compatibility body");
});

await withGa(false, async (c) => {
  // ---- run_pivot_report
  await q(c, "run_pivot_report", { property_id: "123", date_ranges: [{ start_date: "7daysAgo", end_date: "today" }], dimensions: ["country", "browser"], metrics: ["sessions"], pivots: [{ field_names: ["country"], limit: 5 }, { field_names: ["browser"], limit: 3, metric_aggregations: ["TOTAL"] }] });
  assert.ok(calls[0].url.endsWith("/v1beta/properties/123:runPivotReport"));
  assert.deepEqual(json(calls[0].data.pivots), [{ fieldNames: ["country"], limit: "5" }, { fieldNames: ["browser"], limit: "3", metricAggregations: ["TOTAL"] }]);
  pass("run_pivot_report body");

  // ---- batch_run_reports: 5 accepted, 6 and 0 rejected (Google's limit), same body as run_report per item
  const one = { date_ranges: [{ start_date: "7daysAgo", end_date: "today" }], metrics: ["sessions"] };
  await q(c, "batch_run_reports", { property_id: "123", requests: Array(5).fill(one) });
  assert.ok(calls[0].url.endsWith("/v1beta/properties/123:batchRunReports")); assert.equal(calls[0].data.requests.length, 5);
  assert.deepEqual(json(calls[0].data.requests[0]), { dateRanges: [{ startDate: "7daysAgo", endDate: "today" }], dimensions: [], metrics: [{ name: "sessions" }], limit: "100", offset: "0" });
  for (const n of [6, 0]) { calls.length = 0; const r = await call(c, "batch_run_reports", { property_id: "123", requests: Array(n).fill(one) }).catch(() => ({ isError: true })); assert.ok(r.isError && calls.length === 0, `${n} requests`); }
  pass("batch_run_reports: 5 ok, 6 and 0 rejected before Google");

  // ---- raw REST alpha tools (D3): path under DATA_ROOT, no typed client
  setReply(() => ({ ok: 1 }));
  const fun = { isOpenFunnel: false, steps: [{ name: "a", filterExpression: { funnelEventFilter: { eventName: "session_start" } } }] };
  const r = await q(c, "run_funnel_report", { property_id: "properties/123", date_ranges: [{ start_date: "7daysAgo", end_date: "today" }], funnel: fun, return_property_quota: true });
  assert.ok(calls[0].url.endsWith("/v1alpha/properties/123:runFunnelReport") && calls[0].url.startsWith("http")); assert.equal(calls[0].method, "POST");
  assert.deepEqual(json(calls[0].data), { dateRanges: [{ startDate: "7daysAgo", endDate: "today" }], funnel: fun, returnPropertyQuota: true }); assert.deepEqual(JSON.parse(r.content[0].text), { ok: 1 });
  await q(c, "get_property_quotas_snapshot", { property_id: "123" });
  assert.ok(calls[0].url.endsWith("/v1alpha/properties/123/propertyQuotasSnapshot") && calls[0].url.startsWith("http")); assert.equal(calls[0].method, "GET");
  pass("run_funnel_report and get_property_quotas_snapshot: v1alpha REST url, method, body");
  setReply(() => Object.assign(new Error("Funnel steps are invalid"), { status: 400 }));
  const bad = await q(c, "run_funnel_report", { property_id: "123", date_ranges: [{ start_date: "7daysAgo", end_date: "today" }], funnel: fun });
  assert.ok(bad.isError && /run_funnel_report failed: Funnel steps are invalid\. Check the arguments and retry\./.test(bad.content[0].text)); pass("raw REST error: Google's message through the standard copy");
  setReply(() => ({}));

  // ---- run_access_report
  const ar = { date_ranges: [{ start_date: "7daysAgo", end_date: "today" }] };
  await q(c, "run_access_report", { property_id: "123", ...ar, limit: 50 });
  assert.ok(calls[0].url.endsWith("/v1beta/properties/123:runAccessReport"));
  assert.deepEqual(json(calls[0].data), { dateRanges: [{ startDate: "7daysAgo", endDate: "today" }], dimensions: [{ dimensionName: "userEmail" }], metrics: [{ metricName: "accessCount" }], limit: "50" });
  await q(c, "run_access_report", { account_id: "99", ...ar });
  assert.ok(calls[0].url.endsWith("/v1beta/accounts/99:runAccessReport"));
  for (const a of [{}, { property_id: "1", account_id: "2" }]) { const x = await q(c, "run_access_report", { ...ar, ...a }); assert.ok(x.isError && calls.length === 0); }
  pass("run_access_report: property and account entities; neither/both rejected before Google");
});

const ALPHA = ["run_funnel_report", "get_property_quotas_snapshot", "get_enhanced_measurement_settings", "list_annotations", "list_audiences", "list_channel_groups", "list_calculated_metrics", "list_bigquery_links", "create_annotation", "update_annotation", "delete_annotation"];
await withGa(true, async (c) => {
  // ---- alpha labels (AC-12, FR2.4): exactly the alpha set carries the prefix
  for (const t of (await c.listTools()).tools) assert.equal(t.description?.startsWith("(alpha, may change)"), ALPHA.includes(t.name), t.name);
  pass("alpha prefix on exactly the alpha tools present");
  // ---- property-config reads: right endpoint version, parent in url, paging
  const lists: [string, string][] = [["list_data_streams", "/v1beta/properties/123/dataStreams"], ["list_firebase_links", "/v1beta/properties/123/firebaseLinks"], ["list_bigquery_links", "/v1alpha/properties/123/bigQueryLinks"],
    ["list_audiences", "/v1alpha/properties/123/audiences"], ["list_channel_groups", "/v1alpha/properties/123/channelGroups"], ["list_calculated_metrics", "/v1alpha/properties/123/calculatedMetrics"], ["list_annotations", "/v1alpha/properties/123/reportingDataAnnotations"]];
  for (const [n, path] of lists) {
    await q(c, n, { property_id: "123", page_size: 7, page_token: "T" });
    assert.ok(calls[0].url.endsWith(path) && calls[0].method === "GET" && calls[0].params.pageSize === 7 && calls[0].params.pageToken === "T", n + " " + calls[0].url);
  }
  await q(c, "list_annotations", { property_id: "123", filter: 'title="x"' }); assert.equal(calls[0].params.filter, 'title="x"');
  await q(c, "list_audiences", { property_id: "123", filter: "ignored" }); assert.ok(calls.length === 0 || calls[0].params?.filter === undefined);
  pass("7 list tools: endpoint version, parent, paging; filter only on list_annotations");
  await q(c, "get_enhanced_measurement_settings", { property_id: "123", data_stream_id: "456" });
  assert.ok(calls[0].url.endsWith("/v1alpha/properties/123/dataStreams/456/enhancedMeasurementSettings"));
  for (const bad of ["1/../2", "abc"]) { const r = await q(c, "get_enhanced_measurement_settings", { property_id: "123", data_stream_id: bad }).catch(() => ({ isError: true })); assert.ok(r.isError && calls.length === 0, bad); }
  await q(c, "get_data_retention_settings", { property_id: "123" });
  assert.ok(calls[0].url.endsWith("/v1beta/properties/123/dataRetentionSettings"));
  pass("enhanced measurement (id validated) and data retention urls");
});

// ================= writes =================
const WRITE = ["create_key_event", "update_key_event", "delete_key_event", "create_custom_dimension", "update_custom_dimension", "create_custom_metric", "update_custom_metric", "create_annotation", "update_annotation", "delete_annotation", "search_change_history_events"];
const logs: string[] = [], origLog = console.log;
console.log = (...x: unknown[]) => { const l = x.join(" "); if (l.startsWith("{\"audit\"")) logs.push(l); else origLog(...x); };
const audits = (a: string) => logs.filter((l) => JSON.parse(l).audit === a).map((l) => JSON.parse(l));
const done = () => { logs.length = 0; };

await withGa(false, async (c) => {
  const names = (await c.listTools()).tools.map((t) => t.name);
  assert.ok((await c.listTools()).tools.every((t) => (t.annotations as any)?.readOnlyHint === true)); pass("read-only: all 23 tools are annotated readOnlyHint true (FR2.1)");
  assert.equal(names.length, 23); assert.ok(WRITE.every((n) => !names.includes(n))); pass("read-only: none of the 11 write tools is listed (AC-5)");
  const r = await call(c, "create_key_event", { property_id: "123", event_name: "x", counting_method: "ONCE_PER_EVENT" }).catch((e) => ({ isError: true, content: [{ text: String(e) }] }));
  assert.ok(r.isError); assert.equal(calls.length > 0 && calls.at(-1)!.url.includes("keyEvents") && calls.at(-1)!.method === "POST", false); pass("read-only: calling a write tool fails and reaches no Google");
});

await withGa(true, async (c) => {
  const tools = (await c.listTools()).tools, byName = new Map(tools.map((t) => [t.name, t]));
  assert.equal(tools.length, 34); assert.ok(WRITE.every((n) => byName.has(n))); assert.ok(!tools.some((t) => /archive/i.test(t.name)));
  for (const n of WRITE) {
    const a = byName.get(n)!.annotations as any;
    if (n === "search_change_history_events") assert.equal(a.readOnlyHint, true);
    else { assert.equal(a.readOnlyHint, false); assert.equal(a.destructiveHint, n.startsWith("delete_"), n); }
  }
  pass("read+write: 34 tools, write annotations (deletes destructive), no archive tool (AC-6, FR3.2, FR3.4)");

  const ALL = "email t@x.io, secret-value-123";
  setReply((r) => ({ name: r.url.replace(/^https:\/\/analyticsadmin\.googleapis\.com\/v1(beta|alpha)\//, "") + (r.method === "POST" ? "/77" : "") }));
  const T = async (name: string, args: object, want: { method: string; url: string; mask?: string; body?: unknown; resource: string }) => {
    done(); const r = await q(c, name, args);
    assert.ok(!r.isError, name + " " + r.content[0].text);
    assert.equal(calls.length, 1, name); const x = calls[0];
    assert.equal(x.method, want.method, name); assert.ok(x.url.endsWith(want.url), name + " " + x.url);
    assert.equal(x.params?.updateMask, want.mask, name);
    if (want.body !== undefined) assert.deepEqual(json(x.data), want.body, name);
    const a = audits("GA_WRITE"); assert.equal(a.length, 1, name); assert.equal(a[0].tool, name); assert.equal(a[0].property, "123"); assert.equal(a[0].resource, want.resource); assert.equal(a[0].connection, "gk1");
    assert.ok(!logs.join("").includes("t@x.io") && !logs.join("").includes("secret-value-123") && !logs.join("").includes("Holiday"), name + " leaks");
  };
  await T("create_key_event", { property_id: "123", event_name: "sign_up", counting_method: "ONCE_PER_SESSION", default_value: { numeric_value: 5, currency_code: "USD" } },
    { method: "POST", url: "/v1beta/properties/123/keyEvents", body: { eventName: "sign_up", countingMethod: "ONCE_PER_SESSION", defaultValue: { numericValue: 5, currencyCode: "USD" } }, resource: "properties/123/keyEvents/77" });
  await T("update_key_event", { property_id: "123", key_event_id: "9", default_value: { numeric_value: 2, currency_code: "EUR" } },
    { method: "PATCH", url: "/v1beta/properties/123/keyEvents/9", mask: "default_value", body: { defaultValue: { numericValue: 2, currencyCode: "EUR" } }, resource: "properties/123/keyEvents/9" });
  await T("update_key_event", { property_id: "123", key_event_id: "9", counting_method: "ONCE_PER_EVENT" },
    { method: "PATCH", url: "/v1beta/properties/123/keyEvents/9", mask: "counting_method", body: { countingMethod: "ONCE_PER_EVENT" }, resource: "properties/123/keyEvents/9" });
  setReply(() => ({}));
  await T("delete_key_event", { property_id: "123", key_event_id: "9" }, { method: "DELETE", url: "/v1beta/properties/123/keyEvents/9", resource: "properties/123/keyEvents/9" });
  setReply((r) => ({ name: r.url.replace(/^https:\/\/analyticsadmin\.googleapis\.com\/v1(beta|alpha)\//, "") + (r.method === "POST" ? "/77" : "") }));
  await T("create_custom_dimension", { property_id: "123", parameter_name: "plan", display_name: "Plan", scope: "USER", description: ALL },
    { method: "POST", url: "/v1beta/properties/123/customDimensions", body: { parameterName: "plan", displayName: "Plan", scope: "USER", description: ALL }, resource: "properties/123/customDimensions/77" });
  await T("update_custom_dimension", { property_id: "123", custom_dimension_id: "5", display_name: "Plan 2", description: "d2" },
    { method: "PATCH", url: "/v1beta/properties/123/customDimensions/5", mask: "display_name,description", body: { displayName: "Plan 2", description: "d2" }, resource: "properties/123/customDimensions/5" });
  await T("create_custom_metric", { property_id: "123", parameter_name: "n", display_name: "N", measurement_unit: "SECONDS" },
    { method: "POST", url: "/v1beta/properties/123/customMetrics", body: { parameterName: "n", displayName: "N", scope: "EVENT", measurementUnit: "SECONDS" }, resource: "properties/123/customMetrics/77" });
  await T("update_custom_metric", { property_id: "123", custom_metric_id: "6", measurement_unit: "MINUTES" },
    { method: "PATCH", url: "/v1beta/properties/123/customMetrics/6", mask: "measurement_unit", body: { measurementUnit: "MINUTES" }, resource: "properties/123/customMetrics/6" });
  // annotations (alpha endpoint): single date versus range
  await T("create_annotation", { property_id: "123", title: "Holiday sale", color: "BLUE", date: "2026-11-27" },
    { method: "POST", url: "/v1alpha/properties/123/reportingDataAnnotations", body: { title: "Holiday sale", color: "BLUE", annotationDate: { year: 2026, month: 11, day: 27 } }, resource: "properties/123/reportingDataAnnotations/77" });
  await T("update_annotation", { property_id: "123", annotation_id: "8", date: "2026-12-01" },
    { method: "PATCH", url: "/v1alpha/properties/123/reportingDataAnnotations/8", mask: "annotation_date", body: { annotationDate: { year: 2026, month: 12, day: 1 } }, resource: "properties/123/reportingDataAnnotations/8" });
  await T("update_annotation", { property_id: "123", annotation_id: "8", start_date: "2026-12-01", end_date: "2026-12-05", title: "Holiday sale" },
    { method: "PATCH", url: "/v1alpha/properties/123/reportingDataAnnotations/8", mask: "title,annotation_date_range", body: { title: "Holiday sale", annotationDateRange: { startDate: { year: 2026, month: 12, day: 1 }, endDate: { year: 2026, month: 12, day: 5 } } }, resource: "properties/123/reportingDataAnnotations/8" });
  setReply(() => ({}));
  await T("delete_annotation", { property_id: "123", annotation_id: "8" }, { method: "DELETE", url: "/v1alpha/properties/123/reportingDataAnnotations/8", resource: "properties/123/reportingDataAnnotations/8" });
  pass("all write tools: method, endpoint version, body, snake_case mask, exactly one GA_WRITE with tool/property/resource/connection, no emails or values (AC-13..15, AC-19)");

  // ---- empty updates and bad dates never reach Google (AC-17)
  for (const [n, a] of [["update_key_event", { key_event_id: "9" }], ["update_custom_dimension", { custom_dimension_id: "5" }], ["update_custom_metric", { custom_metric_id: "6" }], ["update_annotation", { annotation_id: "8" }]] as const) {
    done(); const r = await q(c, n, { property_id: "123", ...a });
    assert.ok(r.isError && /no fields to update/.test(r.content[0].text) && calls.length === 0 && audits("GA_WRITE").length === 0, n);
  }
  for (const [n, a] of [["create_annotation", { title: "t", color: "RED" }], ["create_annotation", { title: "t", color: "RED", date: "2026-01-01", start_date: "2026-01-01", end_date: "2026-01-02" }], ["update_annotation", { annotation_id: "8", start_date: "2026-01-01" }]] as const) {
    const r = await q(c, n, { property_id: "123", ...a }); assert.ok(r.isError && calls.length === 0, n);
  }
  pass("update with no fields and bad annotation dates: rejected before Google, no GA_WRITE (AC-17)");

  // ---- ids are digits only (path injection)
  for (const bad of ["1/../2", "abc", "9?x=1"]) { const r = await q(c, "delete_key_event", { property_id: "123", key_event_id: bad }).catch(() => ({ isError: true })); assert.ok(r.isError && calls.length === 0, bad); }
  pass("write ids must be digits");

  // ---- change history
  setReply(() => ({ changeHistoryEvents: [] }));
  await q(c, "search_change_history_events", { account_id: "99", property_id: "123", action: ["CREATED"], page_size: 5 });
  assert.ok(calls[0].url.endsWith("/v1beta/accounts/99:searchChangeHistoryEvents") && calls[0].method === "POST");
  assert.deepEqual(json(calls[0].data), { property: "properties/123", action: ["CREATED"], pageSize: 5 }); pass("search_change_history_events request (AC-16 shape)");

  // ---- errors (AC-18, AC-20): Google's message, 403 copy, reconnect copy once
  done(); setReply(() => Object.assign(new Error("Maximum number of key events (30) reached"), { status: 400 }));
  let r = await q(c, "create_key_event", { property_id: "123", event_name: "e", counting_method: "ONCE_PER_EVENT" });
  assert.ok(r.isError && r.content[0].text === "create_key_event failed: Maximum number of key events (30) reached. Check the arguments and retry." && audits("GA_WRITE").length === 0); pass("limit refusal: Google's message, no GA_WRITE (AC-18)");
  setReply(() => Object.assign(new Error("forbidden"), { status: 403 }));
  r = await q(c, "delete_key_event", { property_id: "123", key_event_id: "9" });
  assert.ok(r.isError && /has no access to this property, or this connection's access level does not allow the action/.test(r.content[0].text) && audits("GA_WRITE").length === 0); pass("403: existing access copy");
  done(); setReply(() => Object.assign(new Error("invalid_grant"), { status: 400 }));
  r = await q(c, "update_custom_metric", { property_id: "123", custom_metric_id: "6", description: "d" });
  assert.ok(r.isError && /Remove and re-add the GA connector/.test(r.content[0].text) && audits("GOOGLE_CREDENTIAL_REJECTED").length === 1 && audits("GA_WRITE").length === 0); pass("revoked grant: reconnect copy and one GOOGLE_CREDENTIAL_REJECTED (AC-20)");
  setReply(() => ({}));
});
console.log = origLog;

// ---- ids that go into a URL path are rejected before any Google call (trust boundary), account and property, raw REST included
await withGa(true, async (c) => {
  const dr = [{ start_date: "7daysAgo", end_date: "today" }], fun = { steps: [] };
  const cases: [string, object][] = [];
  for (const bad of ["123/../../x", "123?x=1"]) {
    cases.push(["run_funnel_report", { property_id: bad, date_ranges: dr, funnel: fun }], ["get_property_quotas_snapshot", { property_id: bad }], ["run_access_report", { property_id: bad, date_ranges: dr }]);
  }
  for (const bad of ["9/../1", "9?x=1", "abc"]) cases.push(["search_change_history_events", { account_id: bad }], ["run_access_report", { account_id: bad, date_ranges: dr }]);
  for (const [n, a] of cases) { const r = await q(c, n, a).catch(() => ({ isError: true })); assert.ok(r.isError && calls.length === 0, n + " " + JSON.stringify(a)); }
  pass("traversal ids rejected with no Google call: funnel, quota snapshot, access report, change history");
});

// ---- staging QA fixes
await withGa(true, async (c) => {
  setReply(() => ({}));
  // F-1: Google rejects disallow_ads_personalization in an update mask, so update_custom_dimension no longer offers it (create still does)
  const tools = (await c.listTools()).tools, props = (n: string) => Object.keys((tools.find((t) => t.name === n)!.inputSchema as any).properties);
  assert.ok(props("create_custom_dimension").includes("disallow_ads_personalization"));
  const r = await q(c, "update_custom_dimension", { property_id: "123", custom_dimension_id: "5", display_name: "x", disallow_ads_personalization: true });
  assert.ok(r.isError && /disallow_ads_personalization can only be set when creating a custom dimension \(USER scope only\)/.test(r.content[0].text) && calls.length === 0, "update must refuse the argument loudly, no Google call: " + JSON.stringify(r));
  await q(c, "create_custom_dimension", { property_id: "123", parameter_name: "p", display_name: "P", scope: "USER", disallow_ads_personalization: true });
  assert.equal(calls[0].data.disallowAdsPersonalization, true);
  pass("F-1: update_custom_dimension refuses disallow_ads_personalization with a clear error and no Google call; create still sends it");
  // F-2: runReport (and batch) offer TOTAL/MINIMUM/MAXIMUM only; realtime and pivot keep COUNT
  const rr = { property_id: "123", date_ranges: [{ start_date: "7daysAgo", end_date: "today" }], metrics: ["sessions"] };
  for (const [n, a] of [["run_report", { ...rr, metric_aggregations: ["COUNT"] }], ["batch_run_reports", { property_id: "123", requests: [{ ...rr, metric_aggregations: ["COUNT"] }] }]] as const) {
    const x = await q(c, n, a).catch(() => ({ isError: true })); assert.ok(x.isError && calls.length === 0, n);
  }
  for (const a of ["TOTAL", "MINIMUM", "MAXIMUM"]) { await q(c, "run_report", { ...rr, metric_aggregations: [a] }); assert.deepEqual(calls[0].data.metricAggregations, [a]); }
  const rt = await q(c, "run_realtime_report", { property_id: "123", metrics: ["activeUsers"], metric_aggregations: ["COUNT"] }).catch(() => ({ isError: true }));
  assert.ok(rt.isError && calls.length === 0, "realtime COUNT must be rejected before Google (F-4)");
  await q(c, "run_realtime_report", { property_id: "123", metrics: ["activeUsers"], metric_aggregations: ["TOTAL"] }); assert.deepEqual(calls[0].data.metricAggregations, ["TOTAL"]);
  await q(c, "run_pivot_report", { ...rr, dimensions: ["country"], pivots: [{ field_names: ["country"], limit: 5, metric_aggregations: ["COUNT"] }] }); assert.deepEqual(calls[0].data.pivots[0].metricAggregations, ["COUNT"]);
  pass("F-2/F-4: run_report, batch_run_reports and run_realtime_report reject COUNT before Google; TOTAL passes; pivot keeps COUNT");
});
console.log("\nall GA checks passed");
