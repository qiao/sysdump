import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { getServers } from "node:dns";
import { lookup } from "node:dns/promises";
import { constants, readFileSync } from "node:fs";
import { access, readFile, rm, statfs, writeFile } from "node:fs/promises";
import { createServer, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import { request as httpsRequest } from "node:https";
import os from "node:os";
import { type Duplex, Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setTimeout as sleep } from "node:timers/promises";
import { delimiter, join } from "node:path";
import { parseArgs } from "node:util";
import { getHeapStatistics } from "node:v8";

import { loadAssets } from "./src/assets.ts";
import { INSTANCE_ID, collectSections, countRequest, markListening, type Row, type Section, type Snapshot } from "./src/collect.ts";
import {
  ALLOWS_HTTP, ATTEMPT_WINDOW_MS, EMPTY_TEXT, HOST, MAX_ACTIVE_PROBES, MAX_ATTEMPTS, MAX_OUTBOUND_BODY_CHARACTERS, MAX_PROBES, MAX_SIGN_IN_BODY_BYTES, MAX_SIZE_BYTES,
  MAX_SLEEP_MS, MAX_STREAM_INTERVAL_MS, MAX_STREAM_MS, MAX_WEBSOCKET_MESSAGES, MAX_WEBSOCKET_MS, MAX_WEBSOCKET_PAYLOAD_BYTES, MIN_PASSWORD_LENGTH, MIN_STREAM_INTERVAL_MS,
  NOT_RUN_TEXT, OUTBOUND_TIMEOUT_MS, PASSWORD_ENV, PORT, PROBE_WINDOW_MS, REDACTED, SESSION_SECONDS, SIGN_IN_PATH, STYLE_DOWNLOAD_TIMEOUT_MS, SYSTEM_ROOT, WEBSOCKET_PATH,
} from "./src/config.ts";
import { escapeHtml, formatBytes, formatCount, formatDuration } from "./src/text.ts";
import { sendClockProbe, sendNetworkProbe } from "./src/outbound.ts";
import { buildSummary } from "./src/summary.ts";
import { sendSizeProbe, sendSleepProbe, sendStreamProbe } from "./src/probes.ts";
import { hasSafeTransport, hasSession, hideSessionCookie, loadCredentials, sendSignInPage, signIn } from "./src/sign-in.ts";
import { sendJson, sendText, type JsonValue, type Route, type RouteContext } from "./src/respond.ts";
import { isWebSocketPath, refuseUpgrade, upgradeToWebSocket } from "./src/websocket.ts";

// The redacted view hides the value of a variable or a header whose name has one of these words.
const SECRET_NAME_WORDS: ReadonlySet<string> = new Set([
  "apikey", "auth", "authorization", "bearer", "cert", "certificate", "cookie", "cookies", "credential", "credentials", "dsn", "jwt", "key", "keys",
  "oidc", "otp", "pass", "passwd", "password", "private", "pwd", "salt", "secret", "secrets", "session", "sig", "signature", "token", "tokens",
]);

// The sections where the label of a row is the name of a variable or a header.
const SECTIONS_WITH_SECRET_NAMES: ReadonlySet<string> = new Set(["headers", "env"]);

// The redacted view hides each part of a value that has one of these shapes, in each section.
const SECRET_SHAPES = [
  // A private key in PEM format.
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  // A JSON Web Token: 3 base64url parts, where the first part starts with the encoded text {".
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g,
  // The value of an Authorization header.
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  // The password in a URL, such as postgres://user:password@host.
  /(?<=:\/\/[^\s:/@]*:)[^\s@/]+(?=@)/g,
  // Token formats of common services, which start with a fixed prefix.
  /\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_\w{20,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAIza[\w-]{35}/g,
  // Hexadecimal text of 32 characters or more, such as a hash or a key.
  /\b[a-f0-9]{32,}\b/gi,
];

// Text of 32 characters or more with no space and no slash. `looksRandom` then examines if the text looks random.
const LONG_TOKEN = /[A-Za-z0-9+_=-]{32,}/g;

// Increase this number when a key of the JSON output gets a new name or a new meaning.
const JSON_SCHEMA_VERSION = 1;

// The page shows the first lines of a longer value, with a control that shows the full value.
const LONG_VALUE_CHARACTERS = 320;

const PROBES_SECTION_ID = "probes";

const LIMIT_PROBE_COUNT = 4;

// The page runs only the script of this server, so that markup in a header or a variable cannot run a script.
const PAGE_CSP = "script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

// Each response gets these headers, so that no cache keeps a response and no other site can put the page in a frame.
const SECURITY_HEADERS = {
  "cache-control": "no-store",
  "content-security-policy": "frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-robots-tag": "noindex, nofollow",
};

// Each GET route that shows data. The server sends status 404 for a path that is not in this table.
const ROUTES: ReadonlyMap<string, Route> = new Map<string, Route>([
  ["/", sendPage],
  ["/json", sendJsonSnapshot],
  ["/markdown", sendMarkdown],
  ["/sleep", sendSleepProbe],
  ["/stream", sendStreamProbe],
  ["/size", sendSizeProbe],
  ["/network", sendNetworkProbe],
  ["/clock", sendClockProbe],
]);

// Reads the password before the server takes requests, and removes it from the data that the page shows.
const credentials = loadCredentials();

// Downloads the styles before the server takes requests. These constants must come first, because the top-level await runs at this line.
const assets = await loadAssets();

// If a request has an `Upgrade` header for a path that is not the WebSocket probe, answer it as a request with no `Upgrade` header,
// because a client such as `curl --http2` sends `Upgrade: h2c` with a request for the page. Node.js 24.9 and later read this option.
const server = createServer({ shouldUpgradeCallback: isWebSocketPath }, async (request, response) => {
  const url = new URL(request.url ?? "/", "http://localhost");
  const path = url.pathname;

  // Keep the number of this request, because a request that comes during an await increases the count.
  const requestNumber = countRequest();

  Object.entries(SECURITY_HEADERS).forEach(([name, value]) => response.setHeader(name, value));

  if (!hasSafeTransport(request)) {
    sendText(response, 403, "Use HTTPS or localhost");
    return;
  }

  if (request.method === "POST" && path === SIGN_IN_PATH) {
    await signIn(request, response, { credentials, styles: assets.signIn });
    return;
  }

  // Each other route and method needs a session, so that a client with no session learns nothing about the routes.
  if (!hasSession(request, credentials)) {
    sendSignInPage(response, assets.signIn, { status: 401 });
    return;
  }

  const asset = assets.files.get(path);

  if (request.method === "GET" && asset) {
    // Use "private", so that a shared cache does not serve the file to a client with no session.
    response.writeHead(200, { "content-type": asset.type, "cache-control": "private, max-age=86400" }).end(asset.body);
    return;
  }

  const route = ROUTES.get(path);

  if (request.method !== "GET" || !route) {
    sendText(response, 404, "Not found");
    return;
  }

  try {
    await route({ request, response, url, requestNumber });
  } catch (error) {
    console.error(error);
    sendText(response, 500, "Cannot collect the system data");
  }
});

// An upgrade request goes through the same checks as each other request: the transport, then the session.
server.on("upgrade", (request, socket) => {
  countRequest();

  if (!hasSafeTransport(request)) {
    refuseUpgrade(socket, 403);
    return;
  }

  if (!hasSession(request, credentials)) {
    refuseUpgrade(socket, 401);
    return;
  }

  upgradeToWebSocket(request, socket);
});

server.listen(PORT, HOST, () => {
  markListening();
  console.log(`sysdump is listening on http://${HOST}:${PORT}`);
});

// Stops on Ctrl+C and on "docker stop" without the 10 s kill timeout.
const stop = () => server.close(() => process.exit(0));
process.on("SIGINT", stop);
process.on("SIGTERM", stop);

// Routes

/** The options of `readSnapshot`. */
interface ReadSnapshotOptions {
  isRedacted: boolean;
}

/**
 * Collects the data of the page for one request. The page, the JSON output, and the Markdown output get their sections from this function,
 * so that one redaction applies to each output.
 *
 * @param context The request, the response, and the URL.
 * @param options The view of the sections.
 * @returns The sections and the time of the collection.
 *
 * @example
 * const snapshot = await readSnapshot(context, { isRedacted: true });
 */
async function readSnapshot({ request, requestNumber }: RouteContext, { isRedacted }: ReadSnapshotOptions): Promise<Snapshot> {
  const sections = await collectSections(request.headers, requestNumber);

  return { collectedAt: new Date().toISOString(), isRedacted, sections: isRedacted ? redactSections(sections) : sections };
}

/**
 * Sends the snapshot as the HTML page, or as JSON if the client asks for JSON and not for HTML.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendPage(context); // GET /?redact=1
 */
async function sendPage(context: RouteContext): Promise<void> {
  const accept = context.request.headers.accept ?? "";
  const wantsJson = accept.includes("application/json") && !accept.includes("text/html");

  if (wantsJson) {
    await sendJsonSnapshot(context);
    return;
  }

  const view = readPageView(context.url);
  const snapshot = await readSnapshot(context, { isRedacted: view.isRedacted });
  const html = renderPage(snapshot, view, assets.pageHead);

  context.response.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-security-policy": PAGE_CSP }).end(html);
}

/**
 * Sends the snapshot as JSON, so that a script can compare 2 runtimes.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendJsonSnapshot(context); // GET /json?redact=1
 */
async function sendJsonSnapshot(context: RouteContext): Promise<void> {
  const snapshot = await readSnapshot(context, { isRedacted: isRedactedView(context.url) });

  sendJson(context.response, 200, toJsonSnapshot(snapshot));
}

/**
 * Sends the redacted snapshot as Markdown, so that a person can paste it into an issue or a chat.
 * This route gives the redacted view for each request, because its purpose is to share the text.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendMarkdown(context); // GET /markdown
 */
async function sendMarkdown(context: RouteContext): Promise<void> {
  const snapshot = await readSnapshot(context, { isRedacted: true });

  context.response.writeHead(200, { "content-type": "text/markdown; charset=utf-8" }).end(renderMarkdown(snapshot));
}

/** The JSON form of the snapshot. Each section is an object, so that `jq` and `diff` can address one value by its key. A type alias, so that it is a `JsonValue`. */
type JsonSnapshot = {
  /** Changes when a key gets a new name or a new meaning. */
  schemaVersion: number;
  collectedAt: string;
  /** `true` if the secret values show as `[redacted]`. */
  redacted: boolean;
  /** The facts that a reader looks for first, such as the region and the usable memory in bytes. The sections hold the sources. */
  summary: Record<string, JsonValue>;
  /** The routes of the on-demand probes. The snapshot has no probe result, because a probe sends requests to other hosts. */
  probes: Record<string, string>;
  sections: Record<string, Record<string, JsonValue>>;
};

/**
 * Converts a snapshot to the JSON form. A row with no source gives `null`.
 *
 * @param snapshot The data of the page for one request.
 * @returns The JSON snapshot.
 *
 * @example
 * const body = toJsonSnapshot(snapshot);
 * body.sections.memory.total; // 17179869184
 */
function toJsonSnapshot({ collectedAt, isRedacted, sections }: Snapshot): JsonSnapshot {
  const entries = sections.map(withNoProbeRows).map((section) => {
    const keys = toJsonKeys(section);
    const values = section.rows.map((row, index): [string, JsonValue] => [keys[index] ?? row.label, toJsonValue(row)]);

    return [section.id, Object.fromEntries(values)];
  });

  const summary = Object.assign({}, ...buildSummary(sections).map((item) => item.facts));
  const probes = { outbound: "/network", clock: "/clock" };

  return { schemaVersion: JSON_SCHEMA_VERSION, collectedAt, redacted: isRedacted, summary, probes, sections: Object.fromEntries(entries) };
}

/**
 * Removes the probe rows of a section. A probe row has no data until the reader runs the probe in the page.
 *
 * @param section The section.
 * @returns The section with the data rows only.
 *
 * @example
 * withNoProbeRows(section).rows.every((row) => row.probe === undefined); // true
 */
function withNoProbeRows(section: Section): Section {
  return { ...section, rows: section.rows.filter((row) => row.probe === undefined) };
}

/**
 * Returns the machine value of a row.
 *
 * @param row The row.
 * @returns `null` if the source of the row is absent, the raw value if the row has one, or the text that the page shows.
 *
 * @example
 * toJsonValue({ label: "Total", value: "16.00 GiB", raw: 17179869184 }); // 17179869184
 */
function toJsonValue(row: Row): JsonValue {
  if (row.isAbsent) {
    return null;
  }

  // A raw value of `null` is data: it says that no limit applies or that the host has no such program.
  return row.raw !== undefined ? row.raw : row.value;
}

/**
 * Builds one unique JSON key for each row of a section.
 * A section of identifiers, such as the environment, keeps each label. Each other section gets camel case keys.
 * A key that repeats in the same section, such as a network interface name, gets a numeric suffix.
 *
 * @param section The section.
 * @returns The keys, in the order of the rows.
 *
 * @example
 * toJsonKeys({ id: "memory", title: "Memory", keyLabel: "Measure", mono: false, rows: [{ label: "Process RSS", value: "1 MiB" }] }); // ["processRss"]
 */
function toJsonKeys(section: Section): string[] {
  const seen = new Map<string, number>();

  return section.rows.map((row) => {
    const base = row.key ?? (section.mono ? row.label : toCamelCase(row.label));
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);

    if (count === 0) {
      return base;
    }

    return `${base}-${count + 1}`;
  });
}

/**
 * Converts a label to a camel case key.
 *
 * @param label The label of a row.
 * @returns The key.
 *
 * @example
 * toCamelCase("Process heap used"); // "processHeapUsed"
 */
function toCamelCase(label: string): string {
  const words = label.split(/[^A-Za-z0-9]+/).filter(Boolean);

  return words.map((word, index) => (index === 0 ? word.toLowerCase() : `${word.charAt(0).toUpperCase()}${word.slice(1).toLowerCase()}`)).join("");
}

// Redacted view

/**
 * Examines if a request asks for the redacted view.
 *
 * @param url The request URL.
 * @returns `true` if the query has `redact=1`.
 *
 * @example
 * isRedactedView(new URL("http://localhost/?redact=1")); // true
 */
function isRedactedView(url: URL): boolean {
  return url.searchParams.get("redact") === "1";
}

/**
 * Replaces the secret values of the sections, for a view that a person can share.
 * The function finds a secret by the name of its variable or header, and by the shape of the value in each section.
 * It does not hide IP addresses, hostnames, or paths.
 *
 * @param sections The sections with all values.
 * @returns New sections, where each secret value is `[redacted]`.
 *
 * @example
 * const shared = redactSections(await collectSections(request.headers, 1));
 */
function redactSections(sections: Section[]): Section[] {
  return sections.map((section) => {
    const hasSecretNames = SECTIONS_WITH_SECRET_NAMES.has(section.id);

    return { ...section, rows: section.rows.map((row) => (hasSecretNames && isSecretName(row.label) ? { label: row.label, value: REDACTED } : redactRow(row))) };
  });
}

/**
 * Examines if the name of a variable or a header shows that its value is a secret.
 *
 * @param name The name, such as `DATABASE_PASSWORD`, `x-api-key`, or `sessionToken`.
 * @returns `true` if one word of the name is in the list of secret words.
 *
 * @example
 * isSecretName("STRIPE_SECRET_KEY"); // true
 * isSecretName("GIT_AUTHOR_NAME"); // false, because "author" is a different word than "auth"
 */
function isSecretName(name: string): boolean {
  // Split at each character that is not a letter or a digit, and between a small letter and a capital letter.
  const words = name.split(/[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])/);

  return words.some((word) => SECRET_NAME_WORDS.has(word.toLowerCase()));
}

/**
 * Replaces each secret shape in the value of a row. The raw value for the JSON output gets the same change.
 *
 * @param row The row.
 * @returns The row with no secret shape.
 *
 * @example
 * redactRow({ label: "Arguments", value: "node app.ts --db postgres://user:example@db.example/app" }).value; // "node app.ts --db postgres://user:[redacted]@db.example/app"
 */
function redactRow(row: Row): Row {
  const redacted: Row = { ...row, value: redactText(row.value) };

  if (row.raw !== undefined) {
    redacted.raw = redactJson(row.raw);
  }

  return redacted;
}

/**
 * Replaces each secret shape in a JSON value. The function goes into each array and each object.
 *
 * @param value The JSON value.
 * @returns The value with no secret shape.
 *
 * @example
 * redactJson(["node", "postgres://user:example@db.example/app"]); // ["node", "postgres://user:[redacted]@db.example/app"]
 */
function redactJson(value: JsonValue): JsonValue {
  if (typeof value === "string") {
    return redactText(value);
  }

  if (Array.isArray(value)) {
    return value.map(redactJson);
  }

  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, redactJson(entry)]));
  }

  return value;
}

/**
 * Replaces each part of a text that has the shape of a secret: a known token format, a password in a URL, or long random text.
 *
 * @param text The text.
 * @returns The text with `[redacted]` in place of each secret shape.
 *
 * @example
 * redactText("Authorization: Bearer abcdefgh12345678"); // "Authorization: [redacted]"
 */
function redactText(text: string): string {
  const withNoKnownShape = SECRET_SHAPES.reduce((result, shape) => result.replace(shape, REDACTED), text);

  return withNoKnownShape.replace(LONG_TOKEN, (token) => (looksRandom(token) ? REDACTED : token));
}

/**
 * Examines if a long token looks like random text. A word, a path part, or a number has only 1 or 2 of the 3 character classes.
 *
 * @param token A token of 32 characters or more with no space.
 * @returns `true` if the token has a digit, a small letter, and a capital letter.
 *
 * @example
 * looksRandom("Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A"); // true
 * looksRandom("node_modules-with-a-very-long-directory-name"); // false
 */
function looksRandom(token: string): boolean {
  return /[0-9]/.test(token) && /[a-z]/.test(token) && /[A-Z]/.test(token);
}

/**
 * Renders a snapshot as a Markdown document with one table for each section.
 *
 * @param snapshot The data of the page for one request. The caller asks for redacted sections.
 * @returns The Markdown text.
 *
 * @example
 * const markdown = renderMarkdown(await readSnapshot(context, { isRedacted: true }));
 */
function renderMarkdown({ collectedAt, sections }: Snapshot): string {
  const intro = `# System dump\n\nCollected at ${collectedAt} from instance ${INSTANCE_ID}. Secret values show as ${REDACTED}.`;
  const tables = sections.map(withNoProbeRows).map((section) => {
    const rows = section.rows.map((row) => `| ${toMarkdownCode(row.label)} | ${row.value && !row.isAbsent ? toMarkdownCode(row.value) : row.value || EMPTY_TEXT} |`);

    return [`## ${section.title}`, "", `| ${section.keyLabel} | Value |`, "|---|---|", ...rows].join("\n");
  });

  return `${[intro, ...tables].join("\n\n")}\n`;
}

/**
 * Formats a text as a Markdown code span in a table cell, so that Markdown reads no character of the text as syntax.
 *
 * @param text The text.
 * @returns The code span. A text that has a backtick gets 2 backticks at each end.
 *
 * @example
 * toMarkdownCode("a|b"); // "`a\\|b`"
 */
function toMarkdownCode(text: string): string {
  // A table cell ends at a pipe and at a line break, also in a code span.
  const cell = text.replaceAll("|", "\\|").replace(/\s*\n\s*/g, " ");
  const fence = cell.includes("`") ? "``" : "`";
  const space = cell.includes("`") ? " " : "";

  return `${fence}${space}${cell}${space}${fence}`;
}

// Page rendering

/** The state of the page that the URL holds, so that a link gives the same view to a second reader. */
interface PageView {
  /** `true` if the secret values show as `[redacted]`. */
  isRedacted: boolean;
  /** The filter text. The page shows only the rows that have this text. */
  query: string;
  /** The IDs of the sections that are collapsed. */
  collapsed: ReadonlySet<string>;
}

/**
 * Reads the view of the page from the query of the URL.
 *
 * @param url The request URL.
 * @returns The view.
 *
 * @example
 * readPageView(new URL("http://localhost/?redact=1&q=memory&collapsed=env,headers"));
 */
function readPageView(url: URL): PageView {
  const collapsed = (url.searchParams.get("collapsed") ?? "").split(",").filter(Boolean);

  return { isRedacted: isRedactedView(url), query: (url.searchParams.get("q") ?? "").trim(), collapsed: new Set(collapsed) };
}

/**
 * Builds the URL of the page for a view. The browser script builds the same URL when the reader changes the filter or collapses a section.
 *
 * @param view The view.
 * @param path The path of the route.
 * @returns The path with the query of the view.
 *
 * @example
 * toViewHref({ isRedacted: true, query: "", collapsed: new Set() }, "/"); // "/?redact=1"
 */
function toViewHref(view: PageView, path: string): string {
  const query = new URLSearchParams();

  if (view.isRedacted) {
    query.set("redact", "1");
  }

  if (view.query) {
    query.set("q", view.query);
  }

  if (view.collapsed.size > 0) {
    query.set("collapsed", [...view.collapsed].join(","));
  }

  return query.size > 0 ? `${path}?${query}` : path;
}

/**
 * Returns the text of a row that the filter examines. The browser script examines the same text, which it reads from the page.
 *
 * @param row The row.
 * @returns The label and the shown value in small letters.
 *
 * @example
 * toSearchText({ label: "PATH", value: "/usr/bin" }); // "path\n/usr/bin"
 */
function toSearchText(row: Row): string {
  return `${row.label}\n${row.value || EMPTY_TEXT}`.toLowerCase();
}

/**
 * Renders the full HTML page. Every value goes through `escapeHtml`, because headers and environment values can hold markup.
 *
 * @param snapshot The data of the page for one request.
 * @param view The view from the URL.
 * @param head The HTML for the `<head>` element: the styles and the browser script.
 * @returns The HTML document.
 *
 * @example
 * response.end(renderPage(snapshot, readPageView(url), assets.pageHead));
 */
function renderPage({ collectedAt, sections }: Snapshot, view: PageView, head: string): string {
  const query = view.query.toLowerCase();
  const matches = sections.map((section) => section.rows.map((row) => !query || toSearchText(row).includes(query)));
  const rowCount = sections.reduce((sum, section) => sum + section.rows.length, 0);
  const matchCount = matches.flat().filter(Boolean).length;
  const countText = query ? `${formatCount(matchCount)} of ${formatCount(rowCount)}` : `${formatCount(rowCount)} rows`;

  const navItems = sections.map((section, index) => {
    const count = matches[index]?.filter(Boolean).length ?? 0;

    return `<li><a href="#${section.id}" data-nav="${section.id}" data-empty="${count === 0}"><span>${section.title}</span><span class="vbg-custom-nav-count" data-nav-count>${count}</span></a></li>`;
  });
  // The probes are not rows, so the filter shows no probe.
  const probesNav = `<li><a href="#${PROBES_SECTION_ID}" data-nav="${PROBES_SECTION_ID}" data-empty="${Boolean(query)}"><span>Limit probes</span><span class="vbg-custom-nav-count" data-nav-count data-total="${LIMIT_PROBE_COUNT}">${query ? 0 : LIMIT_PROBE_COUNT}</span></a></li>`;

  const summary = buildSummary(sections).map(
    (item) => `<div class="vbg-custom-summary-item">
<dt>${escapeHtml(item.label)}</dt>
<dd class="vbg-custom-summary-value vbg-custom-fit" title="${escapeHtml(item.value)}"${item.probe ? ` data-probe-summary="${item.probe}"` : ""}><a href="${escapeHtml(item.href)}">${escapeHtml(item.value)}</a></dd>
<dd class="vbg-custom-summary-detail${item.probe ? " vbg-custom-fit" : ""}">${escapeHtml(item.detail)}</dd>
</div>`,
  );

  const viewState = view.isRedacted
    ? `<strong>Redacted view.</strong> Secret values show as ${REDACTED}. IP addresses, hostnames, and paths still show, so read the text before you share it.`
    : `<strong>All values show.</strong> The page hides only its own password and session cookie. Use the redacted view to share the page.`;
  const otherView = { ...view, isRedacted: !view.isRedacted };
  const hiddenInputs = [view.isRedacted ? `<input type="hidden" name="redact" value="1">` : "", view.collapsed.size > 0 ? `<input type="hidden" name="collapsed" value="${escapeHtml([...view.collapsed].join(","))}">` : ""].join("");

  return `<!doctype html>
<html lang="en" class="vbg-custom-page">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>System dump</title>
${head}
</head>
<body class="vbg-report">
<a class="vbg-skip-link" href="#main">Skip to content</a>
<header class="vbg-custom-bar">
<a class="vbg-custom-brand vbg-mono" href="#top">sysdump</a>
<form class="vbg-custom-filter" role="search" method="get" action="/" data-filter-form>
${hiddenInputs}
<label class="vbg-visually-hidden" for="filter">Filter rows in all sections</label>
<input id="filter" name="q" type="search" value="${escapeHtml(view.query)}" placeholder="Filter rows" autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="filter-count" aria-keyshortcuts="/">
<div class="vbg-custom-filter-meta">
<p id="filter-count" role="status" data-filter-count data-total="${rowCount}">${countText}</p>
<button type="button" class="vbg-custom-filter-clear vbg-custom-small-button" data-variant="tertiary" data-action="clear-filter" data-needs-script${query ? "" : " hidden"}>Clear</button>
<kbd class="vbg-custom-key-hint" title="Press / to go to the filter">/</kbd>
</div>
</form>
<span class="vbg-custom-bar-spacer"></span>
<button type="button" class="vbg-custom-jump" data-action="open-palette" data-needs-script aria-haspopup="dialog" aria-keyshortcuts="Meta+K Control+K">Jump to <kbd class="vbg-custom-key-hint">⌘K</kbd></button>
</header>
<div class="vbg-custom-layout">
<nav class="vbg-custom-nav" aria-label="Sections" data-nav-root>
<ol>
<li class="vbg-custom-nav-marker" aria-hidden="true" data-nav-marker></li>
${navItems.join("\n")}
${probesNav}
</ol>
<div class="vbg-custom-nav-help" data-needs-script>
<p>Keyboard</p>
<dl>
<dt><kbd>/</kbd></dt><dd>Filter rows</dd>
<dt><kbd>⌘K</kbd></dt><dd>Jump to a row</dd>
<dt><kbd>j</kbd> <kbd>k</kbd></dt><dd>Next, previous section</dd>
<dt><kbd>c</kbd> <kbd>r</kbd></dt><dd>Copy value, copy row</dd>
<dt><kbd>t</kbd></dt><dd>Back to top</dd>
</dl>
</div>
</nav>
<main id="main" class="vbg-custom-main">
<section class="vbg-custom-opening" aria-labelledby="title">
<div class="vbg-custom-opening-head" data-hide-in-filter${query ? " hidden" : ""}>
<h1 id="title" class="vbg-title">System dump</h1>
<p class="vbg-meta">Collected at <time datetime="${collectedAt}">${collectedAt}</time> from instance <span class="vbg-mono">${INSTANCE_ID}</span>. Load the page again for a new snapshot.</p>
</div>
<div class="vbg-custom-view" data-view="${view.isRedacted ? "redacted" : "full"}">
<p class="vbg-custom-view-state">${viewState}</p>
<div class="vbg-custom-view-actions">
<a class="vbg-button" href="${escapeHtml(toViewHref(otherView, "/"))}" data-view-link>${view.isRedacted ? "Show all values" : "Show the redacted view"}</a>
<a class="vbg-button" href="/markdown" data-action="copy-markdown" title="Copies the redacted snapshot as Markdown tables">Copy as Markdown (redacted)</a>
<a class="vbg-button" href="${view.isRedacted ? "/json?redact=1" : "/json"}">Open as JSON</a>
<button type="button" data-action="toggle-all" data-needs-script>Collapse all</button>
</div>
</div>
<dl class="vbg-custom-summary" aria-label="Summary" data-hide-in-filter${query ? " hidden" : ""}>
${summary.join("\n")}
</dl>
</section>
${sections.map((section, index) => renderSection(section, { matches: matches[index] ?? [], isOpen: query ? true : !view.collapsed.has(section.id), hasQuery: Boolean(query) })).join("\n")}
${renderLimitProbes({ isOpen: !view.collapsed.has(PROBES_SECTION_ID), isHidden: Boolean(query) })}
<p class="vbg-custom-no-match" data-no-match${query && matchCount === 0 ? "" : " hidden"}>No row matches the filter. Clear the filter to see all ${formatCount(rowCount)} rows.</p>
</main>
</div>
<dialog class="vbg-custom-palette" data-palette aria-label="Jump to a section or a row">
<div class="vbg-custom-palette-field">
<label class="vbg-visually-hidden" for="palette-input">Find a section or a row</label>
<input id="palette-input" type="text" placeholder="Find a section or a row" autocomplete="off" autocapitalize="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="palette-list" aria-autocomplete="list">
</div>
<ul id="palette-list" class="vbg-custom-palette-list" role="listbox" aria-label="Results" data-palette-list></ul>
<p class="vbg-custom-palette-foot"><span><kbd>↑</kbd> <kbd>↓</kbd> Move</span><span><kbd>Enter</kbd> Go to the row</span><span><kbd>Esc</kbd> Close</span></p>
</dialog>
<button type="button" class="vbg-custom-top" data-action="top" data-top data-needs-script aria-label="Back to top" aria-keyshortcuts="t"><span aria-hidden="true">↑</span><span class="vbg-custom-top-text">Back to top</span></button>
<p class="vbg-custom-toast" role="status" aria-live="polite" data-toast></p>
</body>
</html>
`;
}

/** The options of `renderSection`. */
interface RenderSectionOptions {
  /** For each row, `true` if the row matches the filter. */
  matches: boolean[];
  isOpen: boolean;
  hasQuery: boolean;
}

/**
 * Renders one section: a heading that collapses the section, the probe panel if the section has one, and the table of the rows.
 *
 * @param section The section.
 * @param options The filter result of each row, and the open state.
 * @returns The HTML of the section.
 *
 * @example
 * renderSection(section, { matches: section.rows.map(() => true), isOpen: true, hasQuery: false });
 */
function renderSection({ id, title, keyLabel, rows, mono, probe }: Section, { matches, isOpen, hasQuery }: RenderSectionOptions): string {
  const valueClass = mono ? "vbg-custom-value vbg-mono" : "vbg-custom-value";
  const keyClass = mono ? "vbg-custom-key vbg-mono" : "vbg-custom-key";
  const rowIds = toRowIds(id, rows);
  const matchCount = matches.filter(Boolean).length;
  const countText = hasQuery ? `${matchCount} of ${rows.length} rows` : `${rows.length} rows`;

  const body = rows
    .map((row, index) => {
      const rowId = rowIds[index] ?? "";
      const hidden = matches[index] ? "" : " hidden";
      const probeValue = row.probe ? ` data-probe-value="${row.probe}"` : "";

      return `<tr id="${rowId}" class="vbg-custom-row" data-row${hidden}><th scope="row" class="${keyClass}"><a href="#${rowId}" class="vbg-custom-anchor">${escapeHtml(row.label)}</a></th><td class="${valueClass}"${probeValue}>${renderValue(row)}</td><td class="vbg-custom-actions" data-actions></td></tr>`;
    })
    .join("\n");

  const panel = probe
    ? `<div class="vbg-custom-probe" data-probe-panel>
<p class="vbg-helper">${escapeHtml(probe.description)}</p>
<div class="vbg-custom-probe-controls">
<a class="vbg-button" href="${probe.route}" data-action="run-probe">${escapeHtml(probe.action)}</a>
</div>
<p class="vbg-custom-probe-status" role="status" data-probe-status>Not run. With no script, the button opens the JSON result.</p>
</div>`
    : "";

  return `<section id="${id}" class="vbg-section vbg-custom-section" aria-labelledby="${id}-title" data-section data-row-format="${id === "env" ? "env" : "text"}"${hasQuery && matchCount === 0 ? " hidden" : ""}>
<details class="vbg-custom-details"${isOpen ? " open" : ""}>
<summary>
<h2 id="${id}-title" class="vbg-heading-24">${title}</h2>
<span class="vbg-custom-section-count" data-section-count data-total="${rows.length}">${countText}</span>
<a href="#${id}" class="vbg-custom-permalink" aria-label="Link to the ${title} section">#</a>
</summary>
<div class="vbg-custom-section-body">
${panel}
<div class="vbg-table-wrap">
<table class="vbg-custom-table">
<caption class="vbg-visually-hidden">${title}, ${rows.length} rows</caption>
<colgroup><col class="vbg-custom-key-col"><col class="vbg-custom-value-col"><col></colgroup>
<thead class="vbg-visually-hidden"><tr><th scope="col">${keyLabel}</th><th scope="col">Value</th><th scope="col">Copy</th></tr></thead>
<tbody>
${body}
</tbody>
</table>
</div>
</div>
</details>
</section>`;
}

/**
 * Renders the value of a row. Text that is not data gets the secondary style, a value with an exact form shows it for the pointer,
 * a long value shows its first lines, and a probe value stays on one line.
 *
 * @param row The row.
 * @returns The HTML of the value.
 *
 * @example
 * renderValue({ label: "Total", value: "16.00 GiB", hint: "17,179,869,184 bytes" }); // '<span title="17,179,869,184 bytes">16.00 GiB</span>'
 */
function renderValue(row: Row): string {
  if (row.probe) {
    return `<div class="vbg-custom-reserved vbg-custom-empty" data-value>${escapeHtml(row.value)}</div>`;
  }

  if (!row.value) {
    return `<span class="vbg-custom-empty" data-empty>${EMPTY_TEXT}</span>`;
  }

  if (row.isAbsent) {
    return `<span class="vbg-custom-empty">${escapeHtml(row.value)}</span>`;
  }

  if (row.hint) {
    return `<span title="${escapeHtml(row.hint)}">${escapeHtml(row.value)}</span>`;
  }

  if (row.value.length > LONG_VALUE_CHARACTERS) {
    return `<div class="vbg-custom-clamp" data-value>${escapeHtml(row.value)}</div><button type="button" class="vbg-custom-more vbg-custom-small-button" data-action="expand" data-needs-script aria-expanded="false" data-label="Show all ${formatCount(row.value.length)} characters">Show all ${formatCount(row.value.length)} characters</button>`;
  }

  return escapeHtml(row.value);
}

/** The options of `renderLimitProbes`. */
interface RenderLimitProbesOptions {
  isOpen: boolean;
  /** `true` if a filter is on. The section has no rows, so it does not show with a filter. */
  isHidden: boolean;
}

/**
 * Renders the section of the limit probes. Each probe is a form, so that it also works with no script: the browser then opens the result of the route.
 *
 * @param options The open state of the section.
 * @returns The HTML of the section.
 *
 * @example
 * renderLimitProbes({ isOpen: true, isHidden: false });
 */
function renderLimitProbes({ isOpen, isHidden }: RenderLimitProbesOptions): string {
  const id = PROBES_SECTION_ID;
  const status = `<p class="vbg-custom-probe-status" role="status" data-probe-status>Not run</p>`;

  return `<section id="${id}" class="vbg-section vbg-custom-section" aria-labelledby="${id}-title" data-section data-no-rows${isHidden ? " hidden" : ""}>
<details class="vbg-custom-details"${isOpen ? " open" : ""}>
<summary>
<h2 id="${id}-title" class="vbg-heading-24">Limit probes</h2>
<span class="vbg-custom-section-count">${LIMIT_PROBE_COUNT} probes</span>
<a href="#${id}" class="vbg-custom-permalink" aria-label="Link to the Limit probes section">#</a>
</summary>
<div class="vbg-custom-section-body">
<p class="vbg-helper">Each probe tests one limit of the platform with a real request to this server. One instance accepts ${MAX_PROBES} probes in each minute and runs ${MAX_ACTIVE_PROBES} probes at the same time.</p>
<div class="vbg-custom-probes">
<form class="vbg-custom-probe" method="get" action="/sleep" data-probe-form="sleep">
<div class="vbg-custom-probe-text">
<h3 class="vbg-heading-16">Maximum request duration</h3>
<p class="vbg-helper">The server waits, then answers. If the platform stops the request first, the result shows after how long. Maximum ${formatCount(MAX_SLEEP_MS)} ms (${MAX_SLEEP_MS / 60_000} minutes).</p>
</div>
<div class="vbg-custom-probe-controls">
<div class="vbg-field"><label class="vbg-label" for="probe-sleep-ms">Wait</label><div class="vbg-unit-field"><input id="probe-sleep-ms" name="ms" type="number" inputmode="numeric" required min="0" max="${MAX_SLEEP_MS}" step="1" value="10000"><span class="vbg-unit-suffix">ms</span></div></div>
<button type="submit">Run</button>
</div>
${status}
</form>
<form class="vbg-custom-probe" method="get" action="/stream" data-probe-form="stream">
<div class="vbg-custom-probe-text">
<h3 class="vbg-heading-16">Streaming</h3>
<p class="vbg-helper">The server sends one chunk every 500 ms. The result shows if the chunks arrive one at a time or all at the end. Maximum ${formatCount(MAX_STREAM_MS)} ms (${MAX_STREAM_MS / 60_000} minutes).</p>
</div>
<div class="vbg-custom-probe-controls">
<input type="hidden" name="interval" value="500">
<div class="vbg-field"><label class="vbg-label" for="probe-stream-ms">Duration</label><div class="vbg-unit-field"><input id="probe-stream-ms" name="ms" type="number" inputmode="numeric" required min="0" max="${MAX_STREAM_MS}" step="1" value="5000"><span class="vbg-unit-suffix">ms</span></div></div>
<button type="submit">Run</button>
</div>
${status}
</form>
<form class="vbg-custom-probe" method="get" action="/size" data-probe-form="size">
<div class="vbg-custom-probe-text">
<h3 class="vbg-heading-16">Maximum response size</h3>
<p class="vbg-helper">The server sends a body of the requested size. The result shows how many bytes arrive. Maximum ${formatCount(MAX_SIZE_BYTES)} bytes (${formatBytes(MAX_SIZE_BYTES)}).</p>
</div>
<div class="vbg-custom-probe-controls">
<div class="vbg-field"><label class="vbg-label" for="probe-size-bytes">Size</label><div class="vbg-unit-field"><input id="probe-size-bytes" name="bytes" type="number" inputmode="numeric" required min="0" max="${MAX_SIZE_BYTES}" step="1" value="5000000"><span class="vbg-unit-suffix">bytes</span></div></div>
<button type="submit">Run</button>
</div>
${status}
</form>
<form class="vbg-custom-probe" data-probe-form="ws" data-needs-script>
<div class="vbg-custom-probe-text">
<h3 class="vbg-heading-16">WebSocket upgrade</h3>
<p class="vbg-helper">The page opens a WebSocket to <span class="vbg-mono">${WEBSOCKET_PATH}</span> and sends 3 messages, which the server sends back. The connection closes after ${MAX_WEBSOCKET_MS / 1000} s or ${MAX_WEBSOCKET_MESSAGES} messages.</p>
</div>
<div class="vbg-custom-probe-controls">
<button type="submit">Run</button>
</div>
${status}
</form>
</div>
</div>
</details>
</section>`;
}

/**
 * Builds one unique, URL-safe element ID for each row, such as `env-PATH` or `headers-user-agent`.
 * A label that repeats in the same section, such as a network interface name, gets a numeric suffix.
 */
function toRowIds(sectionId: string, rows: Row[]): string[] {
  const seen = new Map<string, number>();

  return rows.map((row) => {
    const slug = row.label.replace(/[^A-Za-z0-9_.-]+/g, "-").replace(/^-+|-+$/g, "");
    const base = `${sectionId}-${slug}`;
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);

    if (count === 0) {
      return base;
    }

    return `${base}-${count + 1}`;
  });
}

// System data collection
