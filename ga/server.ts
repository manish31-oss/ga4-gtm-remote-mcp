import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { analyticsdata } from "@googleapis/analyticsdata";
import { analyticsadmin } from "@googleapis/analyticsadmin";
import { z } from "zod";
import { als, audit, fail, gaAuth, gUrl, googleErr, ok } from "../lib/google.js";

const RO = { readOnlyHint: true, destructiveHint: false, openWorldHint: true };
const CREATE = { readOnlyHint: false, destructiveHint: false, openWorldHint: true };
const UPDATE = { ...CREATE, idempotentHint: true };
const DEL = { readOnlyHint: false, destructiveHint: true, openWorldHint: true };
const data = () => analyticsdata({ version: "v1beta", auth: gaAuth() });
const admin = () => analyticsadmin({ version: "v1alpha", auth: gaAuth() });
const adminB = () => analyticsadmin({ version: "v1beta", auth: gaAuth() }); // stable endpoints for everything new that is not alpha-only
/** runFunnelReport and getPropertyQuotasSnapshot are Data API v1alpha and missing from the installed @googleapis package: plain REST through the same authorized client. GA_DATA_ROOT overrides the host for local mocks only. */
const DATA_ROOT = gUrl("GA_DATA_ROOT", "https://analyticsdata.googleapis.com/");
const rest = (path: string, method: "GET" | "POST", data?: object) => gaAuth().request({ url: DATA_ROOT + "v1alpha/" + path, method, data }).then((r) => r.data);
const ALPHA = "(alpha, may change) ";
const prop = (id: string) => `properties/${id.replace(/^properties\//, "")}`;
const accId = z.string().regex(/^(accounts\/)?\d+$/, "Digits only, e.g. 12345").describe("GA account ID, digits only.");
const numId = z.string().regex(/^\d+$/, "Digits only, e.g. 1234567").describe("Numeric resource ID (the last part of the resource name).");
const propId = z.string().regex(/^(properties\/)?\d+$/, "Digits only, e.g. 123456789").describe("GA4 property ID, digits only (e.g. 123456789).");

const pageArgs = { page_size: z.number().int().min(1).max(200).optional().describe("Max items per page (Google caps at 200)."), page_token: z.string().optional().describe("nextPageToken from the previous response.") };
const filter = z.record(z.any()).optional().describe("GA Data API FilterExpression object, passed through as-is.");
const AGG = z.array(z.enum(["TOTAL", "MINIMUM", "MAXIMUM", "COUNT"])).optional().describe("Adds rows with dimension values RESERVED_<AGG> holding the aggregate.");
// runReport (so batch_run_reports) and runRealtimeReport reject COUNT: "Metric aggregation Count is not supported in ReportRequest" (staging QA F-2, F-4). Pivot accepts it.
const AGG_REPORT = z.array(z.enum(["TOTAL", "MINIMUM", "MAXIMUM"])).optional().describe("Adds rows with dimension values RESERVED_<AGG> holding the aggregate.");
const dateRanges = z.array(z.object({ start_date: z.string(), end_date: z.string(), name: z.string().optional() })).min(1).max(4);
const names = (l: string[]) => l.map((name) => ({ name }));
const ranges = (r: z.infer<typeof dateRanges>) => r.map((d) => ({ startDate: d.start_date, endDate: d.end_date, name: d.name }));
/** run_report arguments minus property_id; shared with batch_run_reports. */
const reportShape = {
  date_ranges: dateRanges,
  dimensions: z.array(z.string()).default([]),
  metrics: z.array(z.string()).min(1),
  dimension_filter: filter,
  metric_filter: filter,
  order_bys: z.array(z.record(z.any())).optional(),
  limit: z.number().int().min(1).max(10000).default(100),
  offset: z.number().int().min(0).default(0),
  metric_aggregations: AGG_REPORT,
  keep_empty_rows: z.boolean().optional().describe("Also return rows where every metric is 0."),
  return_property_quota: z.boolean().optional().describe("Add propertyQuota (tokens used and left) to the response."),
  currency_code: z.string().optional().describe("ISO 4217 code, e.g. USD. Default: the property's currency."),
};
const reportBody = (a: z.infer<z.ZodObject<typeof reportShape>>) => ({
  dateRanges: ranges(a.date_ranges), dimensions: names(a.dimensions), metrics: names(a.metrics),
  dimensionFilter: a.dimension_filter, metricFilter: a.metric_filter, orderBys: a.order_bys,
  limit: String(a.limit), offset: String(a.offset),
  metricAggregations: a.metric_aggregations, keepEmptyRows: a.keep_empty_rows, returnPropertyQuota: a.return_property_quota, currencyCode: a.currency_code,
});

/** A write: one GA_WRITE audit line on success (tool, property, resource, connection; never values or emails), Google errors through googleErr. */
async function writeOp(tool: string, property_id: string, f: () => Promise<{ name?: string | null } | undefined>, name?: string) {
  try {
    const r = await f();
    audit("GA_WRITE", { tool, property: prop(property_id).slice(11), resource: r?.name ?? name, connection: als.getStore()?.gk });
    return ok(r ?? {});
  } catch (e) { return fail(googleErr(tool, e)); }
}
/** Body and updateMask from the fields that were passed. map: arg -> [body key, snake_case mask path]. Never "*", never an immutable field. */
const patchOf = (a: Record<string, any>, map: Record<string, [string, string]>) => {
  const requestBody: Record<string, unknown> = {}, paths: string[] = [];
  for (const [arg, [key, path]] of Object.entries(map)) if (a[arg] !== undefined) { requestBody[key] = a[arg]; paths.push(path); }
  return { requestBody, updateMask: paths.join(",") };
};
const noFields = (tool: string, fields: string[]) => fail(`${tool} failed: no fields to update. Pass at least one of: ${fields.join(", ")}. Check the arguments and retry.`);
const ymd = (d: string) => { const [year, month, day] = d.split("-").map(Number); return { year, month, day }; };
const day = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "YYYY-MM-DD");
const defaultValue = z.object({ numeric_value: z.number(), currency_code: z.string().length(3) }).optional().describe("Value and ISO 4217 currency applied when an event has none.");
const dv = (d?: { numeric_value: number; currency_code: string }) => d && { numericValue: d.numeric_value, currencyCode: d.currency_code };
const COUNTING = z.enum(["ONCE_PER_EVENT", "ONCE_PER_SESSION"]);
const UNIT = z.enum(["STANDARD", "CURRENCY", "FEET", "METERS", "KILOMETERS", "MILES", "MILLISECONDS", "SECONDS", "MINUTES", "HOURS"]);
const COLOR = z.enum(["PURPLE", "BROWN", "BLUE", "GREEN", "RED", "CYAN", "ORANGE"]);

async function run<T>(what: string, f: () => Promise<T>) {
  try { return ok(await f()); } catch (e) { return fail(googleErr(what, e)); }
}

export function gaServer(write = false) {
  const s = new McpServer({ name: write ? "ga (read+write)" : "ga (read-only)", version: "2.0.0" });

  s.tool("get_account_summaries", "List the GA accounts and properties the Google account can access. Start here to find property IDs. Pass page_token to read the next page.", { page_token: pageArgs.page_token }, RO,
    ({ page_token }) => run("get_account_summaries", async () => (await admin().accountSummaries.list({ pageSize: 200, pageToken: page_token })).data));

  s.tool("get_property_details", "Get settings of one GA4 property (name, time zone, currency, industry).", { property_id: propId }, RO,
    ({ property_id }) => run("get_property_details", async () => (await admin().properties.get({ name: prop(property_id) })).data));

  s.tool("list_google_ads_links", "List Google Ads links of a GA4 property.", { property_id: propId, ...pageArgs }, RO,
    ({ property_id, page_size, page_token }) => run("list_google_ads_links", async () => (await admin().properties.googleAdsLinks.list({ parent: prop(property_id), pageSize: page_size, pageToken: page_token })).data));

  s.tool("list_key_events", "List key events (conversions) configured on a GA4 property.", { property_id: propId, ...pageArgs }, RO,
    ({ property_id, page_size, page_token }) => run("list_key_events", async () => (await admin().properties.keyEvents.list({ parent: prop(property_id), pageSize: page_size, pageToken: page_token })).data));

  s.tool("get_custom_dimensions_and_metrics", "List custom dimensions and custom metrics defined on a GA4 property.", { property_id: propId }, RO,
    ({ property_id }) => run("get_custom_dimensions_and_metrics", async () => ({
      customDimensions: (await admin().properties.customDimensions.list({ parent: prop(property_id), pageSize: 200 })).data,
      customMetrics: (await admin().properties.customMetrics.list({ parent: prop(property_id), pageSize: 200 })).data,
    })));

  s.tool("run_report", "Run a GA4 Data API report. Dates are 'YYYY-MM-DD', 'today', 'yesterday' or 'NdaysAgo'. Use real GA4 API names, e.g. dimensions ['date','sessionDefaultChannelGroup'], metrics ['sessions','totalRevenue']. Unsure of a name? Use get_metadata, then check_compatibility.",
    { property_id: propId, ...reportShape }, RO,
    (a) => run("run_report", async () => (await data().properties.runReport({ property: prop(a.property_id), requestBody: reportBody(a) })).data));

  s.tool("run_realtime_report", "Run a GA4 realtime report (last 30 minutes by default, or minute_ranges). Realtime dimensions/metrics only, e.g. ['country'], ['activeUsers'].",
    {
      property_id: propId, dimensions: z.array(z.string()).default([]), metrics: z.array(z.string()).min(1), limit: z.number().int().min(1).max(10000).default(100),
      dimension_filter: filter, metric_filter: filter, order_bys: z.array(z.record(z.any())).optional(), metric_aggregations: AGG_REPORT,
      minute_ranges: z.array(z.object({ start_minutes_ago: z.number().int().min(0).max(59), end_minutes_ago: z.number().int().min(0).max(59).optional(), name: z.string().optional() })).max(2).optional()
        .describe("Up to 2 ranges; minutes ago, 0 = now (standard properties go back 29, GA360 59)."),
      return_property_quota: z.boolean().optional(),
    }, RO,
    (a) => run("run_realtime_report", async () => (await data().properties.runRealtimeReport({
      property: prop(a.property_id),
      requestBody: {
        dimensions: names(a.dimensions), metrics: names(a.metrics), limit: String(a.limit),
        dimensionFilter: a.dimension_filter, metricFilter: a.metric_filter, orderBys: a.order_bys, metricAggregations: a.metric_aggregations, returnPropertyQuota: a.return_property_quota,
        minuteRanges: a.minute_ranges?.map((m) => ({ startMinutesAgo: m.start_minutes_ago, endMinutesAgo: m.end_minutes_ago, name: m.name })),
      },
    })).data));

  s.tool("get_metadata", "List the dimensions and metrics a GA4 property supports in run_report, including its custom ones. Use it to find valid API names (apiName). Filter with search (substring of apiName or uiName) or custom_only; with neither, Google's full response is returned.",
    { property_id: propId, search: z.string().optional(), custom_only: z.boolean().optional() }, RO,
    ({ property_id, search, custom_only }) => run("get_metadata", async () => {
      const m: any = (await data().properties.getMetadata({ name: `${prop(property_id)}/metadata` })).data, q = search?.toLowerCase();
      if (!q && !custom_only) return m;
      const keep = (x: any) => (!custom_only || x.customDefinition) && (!q || `${x.apiName} ${x.uiName}`.toLowerCase().includes(q));
      return { ...m, dimensions: m.dimensions?.filter(keep), metrics: m.metrics?.filter(keep) };
    }));

  s.tool("check_compatibility", "Check which dimensions and metrics can be combined in one run_report. Pass the same dimensions, metrics and filters you plan to use; compatibility_filter COMPATIBLE or INCOMPATIBLE narrows the answer. Use get_metadata for valid names.",
    { property_id: propId, dimensions: z.array(z.string()).default([]), metrics: z.array(z.string()).default([]), dimension_filter: filter, metric_filter: filter, compatibility_filter: z.enum(["COMPATIBLE", "INCOMPATIBLE"]).optional() }, RO,
    (a) => run("check_compatibility", async () => (await data().properties.checkCompatibility({
      property: prop(a.property_id),
      requestBody: { dimensions: names(a.dimensions), metrics: names(a.metrics), dimensionFilter: a.dimension_filter, metricFilter: a.metric_filter, compatibilityFilter: a.compatibility_filter },
    })).data));

  const pivot = z.object({ field_names: z.array(z.string()).min(1), limit: z.number().int().min(1).max(10000), order_bys: z.array(z.record(z.any())).optional(), offset: z.number().int().min(0).optional(), metric_aggregations: AGG });
  s.tool("run_pivot_report", "Run a GA4 pivot report: dimensions spread across columns. Each pivot needs field_names (dimensions from 'dimensions') and a limit. Use get_metadata for valid names.",
    {
      property_id: propId, date_ranges: dateRanges, dimensions: z.array(z.string()).min(1), metrics: z.array(z.string()).min(1), pivots: z.array(pivot).min(1).max(4),
      dimension_filter: filter, metric_filter: filter, keep_empty_rows: z.boolean().optional(), return_property_quota: z.boolean().optional(), currency_code: z.string().optional(),
    }, RO,
    (a) => run("run_pivot_report", async () => (await data().properties.runPivotReport({
      property: prop(a.property_id),
      requestBody: {
        dateRanges: ranges(a.date_ranges), dimensions: names(a.dimensions), metrics: names(a.metrics),
        pivots: a.pivots.map((p) => ({ fieldNames: p.field_names, limit: String(p.limit), orderBys: p.order_bys, offset: p.offset === undefined ? undefined : String(p.offset), metricAggregations: p.metric_aggregations })),
        dimensionFilter: a.dimension_filter, metricFilter: a.metric_filter, keepEmptyRows: a.keep_empty_rows, returnPropertyQuota: a.return_property_quota, currencyCode: a.currency_code,
      },
    })).data));

  s.tool("batch_run_reports", "Run up to 5 run_report requests on one property in one call. Each request takes the same arguments as run_report (without property_id).",
    { property_id: propId, requests: z.array(z.object(reportShape)).min(1).max(5) }, RO,
    ({ property_id, requests }) => run("batch_run_reports", async () => (await data().properties.batchRunReports({ property: prop(property_id), requestBody: { requests: requests.map(reportBody) } })).data));

  s.tool("run_funnel_report", ALPHA + "Run a GA4 funnel report. funnel is the Data API Funnel object, e.g. {isOpenFunnel:false, steps:[{name:'Visit', filterExpression:{funnelEventFilter:{eventName:'session_start'}}}, {name:'Buy', filterExpression:{funnelEventFilter:{eventName:'purchase'}}}]}. Optional funnel_breakdown {breakdownDimension:{name}}, funnel_next_action, funnel_visualization_type STANDARD_FUNNEL|TRENDED_FUNNEL, segments.",
    {
      property_id: propId, date_ranges: dateRanges, funnel: z.record(z.any()), funnel_breakdown: z.record(z.any()).optional(), funnel_next_action: z.record(z.any()).optional(),
      funnel_visualization_type: z.enum(["STANDARD_FUNNEL", "TRENDED_FUNNEL"]).optional(), segments: z.array(z.record(z.any())).optional(), dimension_filter: filter,
      limit: z.number().int().min(1).max(10000).optional(), return_property_quota: z.boolean().optional(),
    }, RO,
    (a) => run("run_funnel_report", () => rest(`${prop(a.property_id)}:runFunnelReport`, "POST", {
      dateRanges: ranges(a.date_ranges), funnel: a.funnel, funnelBreakdown: a.funnel_breakdown, funnelNextAction: a.funnel_next_action, funnelVisualizationType: a.funnel_visualization_type,
      segments: a.segments, dimensionFilter: a.dimension_filter, limit: a.limit === undefined ? undefined : String(a.limit), returnPropertyQuota: a.return_property_quota,
    })));

  s.tool("get_property_quotas_snapshot", ALPHA + "Current Data API quota state of a GA4 property: core, realtime and funnel token quotas.", { property_id: propId }, RO,
    ({ property_id }) => run("get_property_quotas_snapshot", () => rest(`${prop(property_id)}/propertyQuotasSnapshot`, "GET")));

  s.tool("run_access_report", "Who accessed GA4 data and when (data-access log). Give exactly one of property_id or account_id. Dimensions e.g. userEmail, accessMechanism, epochTimeMicros; metrics e.g. accessCount.",
    {
      property_id: propId.optional(), account_id: accId.optional(), date_ranges: z.array(z.object({ start_date: z.string(), end_date: z.string() })).min(1).max(4),
      dimensions: z.array(z.string()).min(1).max(9).default(["userEmail"]), metrics: z.array(z.string()).min(1).max(10).default(["accessCount"]),
      dimension_filter: z.record(z.any()).optional(), metric_filter: z.record(z.any()).optional(), order_bys: z.array(z.record(z.any())).optional(),
      limit: z.number().int().min(1).max(100000).optional(), offset: z.number().int().min(0).optional(), include_all_users: z.boolean().optional(), return_entity_quota: z.boolean().optional(),
    }, RO,
    (a) => {
      if (!a.property_id === !a.account_id) return fail("run_access_report failed: give exactly one of property_id or account_id. Check the arguments and retry.");
      const requestBody = {
        dateRanges: a.date_ranges.map((d) => ({ startDate: d.start_date, endDate: d.end_date })), dimensions: a.dimensions.map((dimensionName) => ({ dimensionName })), metrics: a.metrics.map((metricName) => ({ metricName })),
        dimensionFilter: a.dimension_filter, metricFilter: a.metric_filter, orderBys: a.order_bys, limit: a.limit === undefined ? undefined : String(a.limit), offset: a.offset === undefined ? undefined : String(a.offset),
        includeAllUsers: a.include_all_users, returnEntityQuota: a.return_entity_quota,
      };
      return run("run_access_report", async () => a.property_id
        ? (await adminB().properties.runAccessReport({ entity: prop(a.property_id), requestBody })).data
        : (await adminB().accounts.runAccessReport({ entity: `accounts/${a.account_id!.replace(/^accounts\//, "")}`, requestBody })).data);
    });

  // Simple property-level lists. alpha = only in Admin v1alpha (named so in the description); the rest use the stable v1beta endpoints.
  type Page = { pageSize?: number; pageToken?: string; filter?: string };
  const LISTS: [name: string, what: string, alpha: boolean, call: (parent: string, g: Page) => Promise<{ data: unknown }>, extra?: z.ZodRawShape][] = [
    ["list_data_streams", "List the data streams (web, iOS, Android) of a GA4 property.", false, (parent, g) => adminB().properties.dataStreams.list({ parent, ...g })],
    ["list_firebase_links", "List the Firebase links of a GA4 property.", false, (parent, g) => adminB().properties.firebaseLinks.list({ parent, ...g })],
    ["list_bigquery_links", "List the BigQuery links of a GA4 property.", true, (parent, g) => admin().properties.bigQueryLinks.list({ parent, ...g })],
    ["list_audiences", "List the audiences of a GA4 property.", true, (parent, g) => admin().properties.audiences.list({ parent, ...g })],
    ["list_channel_groups", "List the custom channel groups of a GA4 property.", true, (parent, g) => admin().properties.channelGroups.list({ parent, ...g })],
    ["list_calculated_metrics", "List the calculated metrics of a GA4 property.", true, (parent, g) => admin().properties.calculatedMetrics.list({ parent, ...g })],
    ["list_annotations", "List the reporting data annotations of a GA4 property. Optional filter, e.g. title=\"Holiday Sale\" or is_annotation_in_range(\"2025-12-25\", \"2026-01-16\") = true.", true,
      (parent, g) => admin().properties.reportingDataAnnotations.list({ parent, ...g }), { filter: z.string().optional() }],
  ];
  for (const [name, what, alpha, call, extra] of LISTS)
    s.tool(name, (alpha ? ALPHA : "") + what + " Pass page_token to read the next page.", { property_id: propId, ...pageArgs, ...extra }, RO,
      (a: any) => run(name, async () => (await call(prop(a.property_id), { pageSize: a.page_size, pageToken: a.page_token, filter: a.filter })).data));

  s.tool("get_enhanced_measurement_settings", ALPHA + "Get the enhanced-measurement settings (scrolls, outbound clicks, site search, video, file downloads...) of a web data stream. Find data_stream_id with list_data_streams.",
    { property_id: propId, data_stream_id: numId }, RO,
    (a) => run("get_enhanced_measurement_settings", async () => (await admin().properties.dataStreams.getEnhancedMeasurementSettings({ name: `${prop(a.property_id)}/dataStreams/${a.data_stream_id}/enhancedMeasurementSettings` })).data));

  s.tool("get_data_retention_settings", "Get the data-retention settings of a GA4 property (event and user data retention period).", { property_id: propId }, RO,
    ({ property_id }) => run("get_data_retention_settings", async () => (await adminB().properties.getDataRetentionSettings({ name: `${prop(property_id)}/dataRetentionSettings` })).data));

  if (write) {
    const res = (p: string, kind: string, id: string) => `${prop(p)}/${kind}/${id}`;

    s.tool("create_key_event", "Create a key event (conversion) from an event name. Google limits a property to 30 key events and says so when it is reached.",
      { property_id: propId, event_name: z.string().min(1).max(40), counting_method: COUNTING, default_value: defaultValue }, CREATE,
      (a) => writeOp("create_key_event", a.property_id, async () => (await adminB().properties.keyEvents.create({ parent: prop(a.property_id), requestBody: { eventName: a.event_name, countingMethod: a.counting_method, defaultValue: dv(a.default_value) } })).data));
    s.tool("update_key_event", "Update a key event's counting_method or default_value. Only the fields you pass change. Find key_event_id with list_key_events.",
      { property_id: propId, key_event_id: numId, counting_method: COUNTING.optional(), default_value: defaultValue }, UPDATE,
      (a) => {
        const { requestBody, updateMask } = patchOf({ counting_method: a.counting_method, default_value: dv(a.default_value) }, { counting_method: ["countingMethod", "counting_method"], default_value: ["defaultValue", "default_value"] });
        if (!updateMask) return noFields("update_key_event", ["counting_method", "default_value"]);
        const name = res(a.property_id, "keyEvents", a.key_event_id);
        return writeOp("update_key_event", a.property_id, async () => (await adminB().properties.keyEvents.patch({ name, updateMask, requestBody })).data, name);
      });
    s.tool("delete_key_event", "Delete a key event. Recreate it with create_key_event if needed. Find key_event_id with list_key_events.",
      { property_id: propId, key_event_id: numId }, DEL,
      (a) => { const name = res(a.property_id, "keyEvents", a.key_event_id); return writeOp("delete_key_event", a.property_id, async () => { await adminB().properties.keyEvents.delete({ name }); return undefined; }, name); });

    s.tool("create_custom_dimension", "Create a custom dimension. parameter_name is the event or user property name sent by the tag and cannot be changed later. disallow_ads_personalization (excludes the dimension from ads personalization) applies to USER-scoped dimensions only and cannot be changed later. Google limits custom dimensions per property and says so when it is reached.",
      { property_id: propId, parameter_name: z.string().min(1), display_name: z.string().min(1).max(82), scope: z.enum(["EVENT", "USER", "ITEM"]), description: z.string().max(150).optional(), disallow_ads_personalization: z.boolean().optional() }, CREATE,
      (a) => writeOp("create_custom_dimension", a.property_id, async () => (await adminB().properties.customDimensions.create({ parent: prop(a.property_id), requestBody: { parameterName: a.parameter_name, displayName: a.display_name, scope: a.scope, description: a.description, disallowAdsPersonalization: a.disallow_ads_personalization } })).data));
    s.tool("update_custom_dimension", "Update a custom dimension's display_name or description. Only the fields you pass change. disallow_ads_personalization can only be set when creating. parameter_name and scope are immutable. There is no archive tool.",
      { property_id: propId, custom_dimension_id: numId, display_name: z.string().min(1).max(82).optional(), description: z.string().max(150).optional(),
        // Google rejects this in an update mask (QA F-1); fail loudly instead of letting zod drop it and report success.
        disallow_ads_personalization: z.never({ message: "disallow_ads_personalization can only be set when creating a custom dimension (USER scope only)." }).optional() }, UPDATE,
      (a) => {
        const { requestBody, updateMask } = patchOf(a, { display_name: ["displayName", "display_name"], description: ["description", "description"] });
        if (!updateMask) return noFields("update_custom_dimension", ["display_name", "description"]);
        const name = res(a.property_id, "customDimensions", a.custom_dimension_id);
        return writeOp("update_custom_dimension", a.property_id, async () => (await adminB().properties.customDimensions.patch({ name, updateMask, requestBody })).data, name);
      });

    s.tool("create_custom_metric", "Create a custom metric. parameter_name is the event parameter name and cannot be changed later. measurement_unit STANDARD, CURRENCY, FEET, METERS, KILOMETERS, MILES, MILLISECONDS, SECONDS, MINUTES or HOURS; CURRENCY needs restricted_metric_type.",
      { property_id: propId, parameter_name: z.string().min(1), display_name: z.string().min(1).max(82), scope: z.enum(["EVENT"]).default("EVENT"), measurement_unit: UNIT, description: z.string().max(150).optional(), restricted_metric_type: z.array(z.string()).optional() }, CREATE,
      (a) => writeOp("create_custom_metric", a.property_id, async () => (await adminB().properties.customMetrics.create({ parent: prop(a.property_id), requestBody: { parameterName: a.parameter_name, displayName: a.display_name, scope: a.scope, measurementUnit: a.measurement_unit, description: a.description, restrictedMetricType: a.restricted_metric_type } })).data));
    s.tool("update_custom_metric", "Update a custom metric's display_name, description, measurement_unit or restricted_metric_type. Only the fields you pass change. parameter_name and scope are immutable. There is no archive tool.",
      { property_id: propId, custom_metric_id: numId, display_name: z.string().min(1).max(82).optional(), description: z.string().max(150).optional(), measurement_unit: UNIT.optional(), restricted_metric_type: z.array(z.string()).optional() }, UPDATE,
      (a) => {
        const { requestBody, updateMask } = patchOf(a, { display_name: ["displayName", "display_name"], description: ["description", "description"], measurement_unit: ["measurementUnit", "measurement_unit"], restricted_metric_type: ["restrictedMetricType", "restricted_metric_type"] });
        if (!updateMask) return noFields("update_custom_metric", ["display_name", "description", "measurement_unit", "restricted_metric_type"]);
        const name = res(a.property_id, "customMetrics", a.custom_metric_id);
        return writeOp("update_custom_metric", a.property_id, async () => (await adminB().properties.customMetrics.patch({ name, updateMask, requestBody })).data, name);
      });

    // Annotations (alpha): a single day (date) or a range (start_date + end_date), YYYY-MM-DD.
    const dates = { date: day.optional().describe("A single day."), start_date: day.optional().describe("Range start (with end_date)."), end_date: day.optional().describe("Range end (with start_date).") };
    const when = (a: { date?: string; start_date?: string; end_date?: string }) => ({
      annotation_date: a.date ? ymd(a.date) : undefined,
      annotation_date_range: a.start_date && a.end_date ? { startDate: ymd(a.start_date), endDate: ymd(a.end_date) } : undefined,
    });
    const badDates = (a: { date?: string; start_date?: string; end_date?: string }, need: boolean) =>
      (!!a.start_date !== !!a.end_date || (a.date && a.start_date) || (need && !a.date && !a.start_date)) ? "Give either date, or both start_date and end_date" : null;
    s.tool("create_annotation", ALPHA + "Create a reporting-data annotation (a note on GA4 charts), on one day (date) or a range (start_date and end_date, YYYY-MM-DD).",
      { property_id: propId, title: z.string().min(1), color: COLOR, description: z.string().optional(), ...dates }, CREATE,
      (a) => {
        const bad = badDates(a, true); if (bad) return fail(`create_annotation failed: ${bad}. Check the arguments and retry.`);
        const w = when(a);
        return writeOp("create_annotation", a.property_id, async () => (await admin().properties.reportingDataAnnotations.create({ parent: prop(a.property_id), requestBody: { title: a.title, color: a.color, description: a.description, annotationDate: w.annotation_date, annotationDateRange: w.annotation_date_range } })).data);
      });
    s.tool("update_annotation", ALPHA + "Update an annotation's title, description, color or date (date, or start_date and end_date). Only the fields you pass change. System-generated annotations can't be changed. Find annotation_id with list_annotations.",
      { property_id: propId, annotation_id: numId, title: z.string().min(1).optional(), color: COLOR.optional(), description: z.string().optional(), ...dates }, UPDATE,
      (a) => {
        const bad = badDates(a, false); if (bad) return fail(`update_annotation failed: ${bad}. Check the arguments and retry.`);
        const w = when(a);
        const { requestBody, updateMask } = patchOf({ title: a.title, description: a.description, color: a.color, ...w }, { title: ["title", "title"], description: ["description", "description"], color: ["color", "color"], annotation_date: ["annotationDate", "annotation_date"], annotation_date_range: ["annotationDateRange", "annotation_date_range"] });
        if (!updateMask) return noFields("update_annotation", ["title", "description", "color", "date", "start_date+end_date"]);
        const name = res(a.property_id, "reportingDataAnnotations", a.annotation_id);
        return writeOp("update_annotation", a.property_id, async () => (await admin().properties.reportingDataAnnotations.patch({ name, updateMask, requestBody })).data, name);
      });
    s.tool("delete_annotation", ALPHA + "Delete an annotation. Recreate it with create_annotation if needed. Find annotation_id with list_annotations.",
      { property_id: propId, annotation_id: numId }, DEL,
      (a) => { const name = res(a.property_id, "reportingDataAnnotations", a.annotation_id); return writeOp("delete_annotation", a.property_id, async () => { await admin().properties.reportingDataAnnotations.delete({ name }); return undefined; }, name); });

    // A read, but Google requires analytics.edit for it, so it lives in this block.
    s.tool("search_change_history_events", "Search the change history of a GA account: who changed what and when. Optional property_id, resource_type[] (e.g. PROPERTY, KEY_EVENT), action[] (CREATED, UPDATED, DELETED), actor_email[], earliest_change_time and latest_change_time (RFC 3339).",
      { account_id: accId, property_id: propId.optional(), resource_type: z.array(z.string()).optional(), action: z.array(z.string()).optional(), actor_email: z.array(z.string()).optional(), earliest_change_time: z.string().optional(), latest_change_time: z.string().optional(), ...pageArgs }, RO,
      (a) => run("search_change_history_events", async () => (await adminB().accounts.searchChangeHistoryEvents({
        account: `accounts/${a.account_id.replace(/^accounts\//, "")}`,
        requestBody: { property: a.property_id ? prop(a.property_id) : undefined, resourceType: a.resource_type, action: a.action, actorEmail: a.actor_email, earliestChangeTime: a.earliest_change_time, latestChangeTime: a.latest_change_time, pageSize: a.page_size, pageToken: a.page_token },
      })).data));
  }

  return s;
}
