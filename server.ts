import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { getServers } from "node:dns";
import { lookup } from "node:dns/promises";
import { constants } from "node:fs";
import { access, readFile, rm, statfs, writeFile } from "node:fs/promises";
import { createServer, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import { request as httpsRequest } from "node:https";
import os from "node:os";
import { type Duplex, Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setTimeout as sleep } from "node:timers/promises";
import { delimiter, join } from "node:path";
import { text } from "node:stream/consumers";
import { parseArgs } from "node:util";
import { getHeapStatistics } from "node:v8";

// Listen on loopback by default, so a local run does not show the environment to the network. The Docker image sets HOST=0.0.0.0.
const host = process.env.HOST ?? "127.0.0.1";
const port = Number(process.env.PORT ?? 3000);

const PASSWORD_ENV = "SYSDUMP_PASSWORD";

// Plain HTTP sends the password as clear text, so the server refuses it unless this variable is "1".
const allowsHttp = process.env.SYSDUMP_ALLOW_HTTP === "1";

// A shorter password is too easy to guess, because the attempt limit holds only in one process.
const MIN_PASSWORD_LENGTH = 12;

// The page shows this text in place of the password and the session cookie.
const REDACTED = "[redacted]";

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

// Separates the keys of sysdump from other uses of the same password.
const KEY_SALT = "sysdump-v1";

// The server reads the Linux system files, such as /proc/self/status, below this directory.
// The tests set it to a directory of example files, so that the Linux parsers also run on macOS.
const SYSTEM_ROOT = process.env.SYSDUMP_FS_ROOT ?? "";

// Increase this number when a key of the JSON output gets a new name or a new meaning.
const JSON_SCHEMA_VERSION = 1;

const SIGN_IN_PATH = "/login";
const SESSION_COOKIE = "sysdump_session";
const SESSION_SECONDS = 3600;
const MAX_SIGN_IN_BODY_BYTES = 4096;

// One process accepts this many sign-in attempts from all clients in each window.
const MAX_ATTEMPTS = 10;
const ATTEMPT_WINDOW_MS = 60_000;

// One process accepts this many probe requests from all clients in each window, because each probe uses time, memory, or bandwidth of the host.
const MAX_PROBES = 30;
const PROBE_WINDOW_MS = 60_000;

// One process runs this many probes at the same time, so that long probes cannot hold many connections.
const MAX_ACTIVE_PROBES = 4;

// 900 s is the longest request that the common platforms permit, so a longer sleep finds no new limit.
const MAX_SLEEP_MS = 900_000;
const MAX_STREAM_MS = 900_000;
const MIN_STREAM_INTERVAL_MS = 100;
const MAX_STREAM_INTERVAL_MS = 60_000;

// 64 MiB is above the response limits of the common platforms, and one request cannot use more bandwidth than that.
const MAX_SIZE_BYTES = 64 * 1024 * 1024;

// The size probe sends this buffer of zero bytes again and again.
const FILLER = Buffer.alloc(64 * 1024);

const WEBSOCKET_PATH = "/ws";

// RFC 6455 gives this fixed text for the handshake.
const WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WEBSOCKET_OPCODE_TEXT = 0x1;
const WEBSOCKET_OPCODE_CLOSE = 0x8;
const WEBSOCKET_OPCODE_PING = 0x9;
const WEBSOCKET_OPCODE_PONG = 0xa;
const WEBSOCKET_CLOSE_NORMAL = 1000;
const WEBSOCKET_CLOSE_PROTOCOL = 1002;
const WEBSOCKET_CLOSE_POLICY = 1008;
const WEBSOCKET_CLOSE_TOO_LARGE = 1009;

// A frame with a longer payload needs the extended length field of RFC 6455.
const MAX_WEBSOCKET_PAYLOAD_BYTES = 125;
const MAX_WEBSOCKET_MESSAGES = 100;
const MAX_WEBSOCKET_MS = 30_000;

// The outbound probes send requests to these hosts. No other route sends a request to a different host after the start.
// The 2 Cloudflare URLs have IP addresses, so each one tests one IP version with no DNS lookup, and each one reports the egress address.
const NETWORK_TARGETS: NetworkTarget[] = [
  { id: "cloudflareIpv4", label: "1.1.1.1 over IPv4", url: "https://1.1.1.1/cdn-cgi/trace", egress: "ipv4" },
  { id: "cloudflareIpv6", label: "2606:4700:4700::1111 over IPv6", url: "https://[2606:4700:4700::1111]/cdn-cgi/trace", egress: "ipv6" },
  { id: "google", label: "www.google.com", url: "https://www.google.com/generate_204" },
];
const DNS_PROBE_HOST = "www.google.com";

// The clock probe reads the Date header of this URL. The response has no body.
const CLOCK_URL = "https://www.google.com/generate_204";

// Each outbound request and the DNS lookup stop after this time.
const OUTBOUND_TIMEOUT_MS = 3000;
const MAX_OUTBOUND_BODY_CHARACTERS = 4096;

const INCORRECT_MESSAGE = "The password is incorrect.";
const LOCKED_MESSAGE = "Too many attempts. Try again in 1 minute.";

const LOCAL_HOSTNAMES: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

// Each response gets these headers, so that no cache keeps a response and no other site can put the page in a frame.
const SECURITY_HEADERS = {
  "cache-control": "no-store",
  "content-security-policy": "frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-robots-tag": "noindex, nofollow",
};

const BRAND_CSS_URL = "https://vercel.com/geist/vercel-brand.css";
const FONTS_CSS_URL = "https://fonts.googleapis.com/css2?family=Geist:wght@400..600&family=Geist+Mono:wght@400..600&display=block";

// Limits the startup delay when the host has no internet access.
const FETCH_TIMEOUT_MS = 5000;

// Google Fonts sends woff2 files only to a browser user agent.
const BROWSER_USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0 Safari/537.36";

const PAGE_CSS = `/* Gives every table the same column split, so values line up from one section to the next. */
.vbg-custom-table {
  table-layout: fixed;
}

.vbg-custom-key-col {
  width: 28%;
}

/* Values carry the data, so they get the primary color. Keys get the secondary color. */
.vbg-custom-value {
  color: var(--vbg-text-primary);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.vbg-custom-key {
  color: var(--vbg-text-secondary);
  font-weight: var(--vbg-weight-regular);
  overflow-wrap: anywhere;
}

.vbg-custom-empty {
  color: var(--vbg-text-secondary);
  font-style: italic;
}

/* Marks the row under the pointer, so the eye can follow it across the gap between key and value. */
.vbg-custom-section tbody tr:hover {
  background: var(--vbg-surface-secondary);
}

.vbg-custom-nav {
  display: flex;
  flex-wrap: wrap;
  gap: var(--vbg-space-2) var(--vbg-space-5);
  margin-top: var(--vbg-space-4);
}

.vbg-custom-nav a {
  color: var(--vbg-text-primary);
  text-decoration: none;
}

.vbg-custom-nav a:hover {
  text-decoration: underline;
}

.vbg-custom-section,
.vbg-custom-row {
  scroll-margin-top: var(--vbg-space-6);
}

/* Each section heading and each key links to itself, so a reader can copy a deep link. */
.vbg-custom-anchor {
  color: inherit;
  text-decoration: none;
}

.vbg-custom-anchor:hover {
  text-decoration: underline;
}

/* Marks the row that the URL hash points to. The text color also changes, so the mark does not rely on the background alone. */
.vbg-custom-row:target {
  background: var(--vbg-border-subtle);
}

.vbg-custom-row:target .vbg-custom-key {
  color: var(--vbg-text-primary);
}

/* Keeps each summary value on one line, so long hostnames or OS names cannot push the row out of line. The tables show the full value. */
.vbg-custom-fit {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}`;

const SIGN_IN_CSS = `/* Puts the form in the center, because the form is the only object on the page. */
.vbg-custom-sign-in {
  align-content: center;
  box-sizing: border-box;
  display: grid;
  justify-items: center;
  min-height: 100dvh;
  padding: var(--vbg-space-6);
}

.vbg-custom-sign-in-form {
  display: grid;
  gap: var(--vbg-space-6);
  max-width: 20rem;
  min-width: 0;
  width: 100%;
}

.vbg-custom-sign-in-form > * {
  margin: 0;
}

/* Keeps one line for the error message, so the message moves no content when it shows. */
.vbg-custom-sign-in-status {
  min-height: var(--vbg-leading-caption);
}`;

const REMOTE_LINKS = `<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Geist:wght@400..600&family=Geist+Mono:wght@400..600&display=block" referrerpolicy="no-referrer">
<link rel="stylesheet" href="https://vercel.com/geist/vercel-brand.css">`;

const REMOTE_HEAD = `${REMOTE_LINKS}
<style>
${PAGE_CSS}
</style>`;

/** The data that a route gets for one request. */
interface RouteContext {
  request: IncomingMessage;
  response: ServerResponse;
  /** The request URL. The origin is a placeholder, because a route uses only the path and the query. */
  url: URL;
  /** The position of the request in the requests of this instance. The first request has the number 1. */
  requestNumber: number;
}

/** Sends the response of one GET route. The server calls a route only for a client with a session. */
type Route = (context: RouteContext) => Promise<void> | void;

// Each GET route that shows data. The server sends status 404 for a path that is not in this table.
const ROUTES: ReadonlyMap<string, Route> = new Map<string, Route>([
  ["/", sendSnapshot],
  ["/json", sendJson],
  ["/markdown", sendMarkdown],
  ["/sleep", sendSleepProbe],
  ["/stream", sendStreamProbe],
  ["/size", sendSizeProbe],
  ["/network", sendNetworkProbe],
  ["/clock", sendClockProbe],
]);

// Reads the password before the server takes requests, and removes it from the data that the page shows.
const credentials = loadCredentials();

// The identity of this process. A platform that starts a second instance gives a different ID and a lower request count.
const instance = {
  id: randomBytes(6).toString("hex"),
  startedAt: Date.now() - process.uptime() * 1000,
  listeningAt: 0,
  firstRequestAt: 0,
  requestCount: 0,
};

// The count of the sign-in attempts in the current window.
const attempts: WindowCounter = { count: 0, windowStart: 0 };

// The count of the probes in the current window, and the count of the probes that run now.
const probes = { count: 0, windowStart: 0, active: 0 };

// Downloads the styles before the server takes requests. These constants must come first, because the top-level await runs at this line.
const assets = await loadAssets();

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? "/", "http://localhost");
  const path = url.pathname;

  instance.requestCount += 1;
  instance.firstRequestAt ||= Date.now();

  // Keep the number of this request, because a request that comes during an await increases the count.
  const requestNumber = instance.requestCount;

  Object.entries(SECURITY_HEADERS).forEach(([name, value]) => response.setHeader(name, value));

  if (!hasSafeTransport(request)) {
    response.writeHead(403, { "content-type": "text/plain" }).end("Use HTTPS or localhost\n");
    return;
  }

  if (request.method === "POST" && path === SIGN_IN_PATH) {
    await signIn(request, response);
    return;
  }

  // Each other route and method needs a session, so that a client with no session learns nothing about the routes.
  if (!hasSession(request.headers.cookie, Date.now())) {
    sendSignInPage(response, { status: 401 });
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
    response.writeHead(404, { "content-type": "text/plain" }).end("Not found\n");
    return;
  }

  try {
    await route({ request, response, url, requestNumber });
  } catch (error) {
    console.error(error);
    response.writeHead(500, { "content-type": "text/plain" }).end("Cannot collect the system data\n");
  }
});

server.on("upgrade", upgradeToWebSocket);

server.listen(port, host, () => {
  instance.listeningAt = Date.now();
  console.log(`sysdump is listening on http://${host}:${port}`);
});

// Stops on Ctrl+C and on "docker stop" without the 10 s kill timeout.
const stop = () => server.close(() => process.exit(0));
process.on("SIGINT", stop);
process.on("SIGTERM", stop);

// Password protection

/** The keys that the server derives from the password. The server does not keep the password. */
interface Credentials {
  /** The server compares this key with the key of each sign-in attempt. */
  verifier: Buffer;
  /** Signs the session cookie. A new password gives a new key, so the old sessions stop. */
  sessionKey: Buffer;
}

/** The options of `sendSignInPage`. */
interface SendSignInPageOptions {
  status: number;
  message?: string;
}

/**
 * Reads the password from the `--password` flag or from `SYSDUMP_PASSWORD`. The flag wins.
 * Makes a random password and prints it one time if the two are not set.
 * Stops the process if the arguments are not correct or the password is too short.
 *
 * @returns The keys that the server derives from the password.
 *
 * @example
 * const credentials = loadCredentials();
 */
function loadCredentials(): Credentials {
  const configured = readPasswordFlag() ?? process.env[PASSWORD_ENV];

  if (configured === undefined) {
    const generated = randomBytes(24).toString("base64url");

    console.error(`No password is set, so sysdump made this password:\n\n  ${generated}\n`);
    console.error(`Each start and each instance makes a different password. Set ${PASSWORD_ENV} on a platform that keeps logs or runs more than one instance.`);

    return deriveCredentials(generated);
  }

  if (configured.length < MIN_PASSWORD_LENGTH) {
    console.error(`The password must have ${MIN_PASSWORD_LENGTH} characters or more.`);
    process.exit(1);
  }

  hidePassword(configured);

  return deriveCredentials(configured);
}

/**
 * Reads the value of the `--password` flag. Stops the process if the arguments are not correct.
 * The error message of `parseArgs` can contain a part of the password, so this function prints a fixed message.
 *
 * @returns The flag value, or `undefined` if the flag is not set.
 *
 * @example
 * const password = readPasswordFlag(); // "node server.ts --password example" gives "example"
 */
function readPasswordFlag(): string | undefined {
  try {
    return parseArgs({ options: { password: { type: "string" } } }).values.password;
  } catch {
    console.error("The arguments are not correct. Usage: node server.ts [--password <password>]");
    process.exit(1);
  }
}

/**
 * Replaces the password in the environment and in the arguments of this process, because the page shows them.
 * Other tools can copy the arguments into the environment, so this function examines each value.
 *
 * @param password The configured password.
 * @returns Nothing.
 *
 * @example
 * hidePassword("example-password"); // process.argv now holds "--password", "[redacted]"
 */
function hidePassword(password: string): void {
  if (process.env[PASSWORD_ENV] !== undefined) {
    process.env[PASSWORD_ENV] = REDACTED;
  }

  Object.entries(process.env).forEach(([name, value]) => {
    if (value?.includes(password)) {
      process.env[name] = value.replaceAll(password, REDACTED);
    }
  });

  [process.argv, process.execArgv].forEach((list) => {
    list.forEach((argument, index) => {
      list[index] = argument.replaceAll(password, REDACTED);
    });
  });
}

/**
 * Derives the keys from a password with scrypt, so that a guess costs much CPU time and memory.
 *
 * @param password The password.
 * @returns The key for the password check and the key for the session cookie.
 *
 * @example
 * const { verifier } = deriveCredentials("example-password");
 */
function deriveCredentials(password: string): Credentials {
  const key = scryptSync(password, KEY_SALT, 64);

  return { verifier: key.subarray(0, 32), sessionKey: key.subarray(32) };
}

/**
 * Handles the sign-in form. Sets the session cookie and sends the client to the page if the password is correct.
 *
 * @param request The POST request of the sign-in form.
 * @param response The response.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await signIn(request, response);
 */
async function signIn(request: IncomingMessage, response: ServerResponse): Promise<void> {
  // If a browser says that a different site sent the form, refuse the request, because
  // a different site must not use the browser of a user to try passwords.
  const fetchSite = request.headers["sec-fetch-site"];
  const isFromOtherSite = fetchSite !== undefined && fetchSite !== "same-origin";

  if (isFromOtherSite) {
    response.writeHead(403, { "content-type": "text/plain" }).end("Forbidden\n");
    return;
  }

  // If the body has no length or is too large, refuse the request, because the server must not buffer a body with no limit.
  const hasSmallBody = Number(request.headers["content-length"]) <= MAX_SIGN_IN_BODY_BYTES;

  if (!hasSmallBody) {
    response.writeHead(413, { "content-type": "text/plain", connection: "close" }).end("The request is too large\n");
    return;
  }

  const now = Date.now();

  if (!takeAttempt(now)) {
    response.setHeader("retry-after", Math.ceil((attempts.windowStart + ATTEMPT_WINDOW_MS - now) / 1000));
    sendSignInPage(response, { status: 429, message: LOCKED_MESSAGE });
    return;
  }

  const password = new URLSearchParams(await text(request)).get("password") ?? "";

  if (!isCorrectPassword(password)) {
    sendSignInPage(response, { status: 401, message: INCORRECT_MESSAGE });
    return;
  }

  response.writeHead(303, { location: "/", "set-cookie": createSessionCookie(request, now) }).end();
}

/**
 * Counts one sign-in attempt. The count includes correct passwords and comes before the password check,
 * so that many requests at the same time cannot get more checks than the limit.
 *
 * @param now The current time in milliseconds.
 * @returns `true` if the attempt is in the limit of the current window.
 *
 * @example
 * if (!takeAttempt(Date.now())) {
 *   // Send status 429.
 * }
 */
function takeAttempt(now: number): boolean {
  return takeSlot(attempts, MAX_ATTEMPTS, ATTEMPT_WINDOW_MS, now);
}

/** The count of the events in the current time window of a rate limit. */
interface WindowCounter {
  count: number;
  windowStart: number;
}

/**
 * Counts one event against a rate limit. A new window starts when the current window is older than its length.
 *
 * @param counter The counter of the limit. The function changes it.
 * @param max The count of events that one window permits.
 * @param windowMs The length of a window in milliseconds.
 * @param now The current time in milliseconds.
 * @returns `true` if the event is in the limit of the current window.
 *
 * @example
 * takeSlot(probes, 30, 60_000, Date.now()); // true for the first 30 calls in one minute
 */
function takeSlot(counter: WindowCounter, max: number, windowMs: number, now: number): boolean {
  const isNewWindow = now - counter.windowStart >= windowMs;

  if (isNewWindow) {
    counter.windowStart = now;
    counter.count = 0;
  }

  counter.count += 1;

  return counter.count <= max;
}

/**
 * Compares a password with the configured password in constant time.
 *
 * @param password The password from the sign-in form.
 * @returns `true` if the password is correct.
 *
 * @example
 * isCorrectPassword("a wrong password"); // false
 */
function isCorrectPassword(password: string): boolean {
  return timingSafeEqual(deriveCredentials(password).verifier, credentials.verifier);
}

/**
 * Signs the expiry time of a session with the session key.
 *
 * @param expiresAt The expiry time in milliseconds, as the cookie holds it.
 * @returns The signature in base64url.
 *
 * @example
 * const signature = signSession("1765152000000");
 */
function signSession(expiresAt: string): string {
  return createHmac("sha256", credentials.sessionKey).update(expiresAt).digest("base64url");
}

/**
 * Builds the `Set-Cookie` value for a new session. JavaScript cannot read the cookie, and a different site cannot send it.
 *
 * @param request The sign-in request.
 * @param now The current time in milliseconds.
 * @returns The `Set-Cookie` header value.
 *
 * @example
 * response.setHeader("set-cookie", createSessionCookie(request, Date.now()));
 */
function createSessionCookie(request: IncomingMessage, now: number): string {
  const expiresAt = String(now + SESSION_SECONDS * 1000);
  const attributes = [`${SESSION_COOKIE}=${expiresAt}.${signSession(expiresAt)}`, "HttpOnly", "SameSite=Strict", "Path=/", `Max-Age=${SESSION_SECONDS}`];

  // Safari refuses a Secure cookie on http://localhost, so only an HTTPS request gets the Secure attribute.
  if (getForwardedProto(request) === "https") {
    attributes.push("Secure");
  }

  return attributes.join("; ");
}

/**
 * Examines the session cookie of a request.
 *
 * @param cookieHeader The `Cookie` request header.
 * @param now The current time in milliseconds.
 * @returns `true` if the cookie has a correct signature and the session has not expired.
 *
 * @example
 * hasSession("sysdump_session=1765152000000.c2lnbmF0dXJl", Date.now()); // false
 */
function hasSession(cookieHeader: string | undefined, now: number): boolean {
  if (!cookieHeader) {
    return false;
  }

  const prefix = `${SESSION_COOKIE}=`;
  const cookie = cookieHeader.split(";").map((part) => part.trim()).find((part) => part.startsWith(prefix));

  if (!cookie) {
    return false;
  }

  const [expiresAt = "", signature = ""] = cookie.slice(prefix.length).split(".");
  const given = Buffer.from(signature);
  const expected = Buffer.from(signSession(expiresAt));
  const hasCorrectSignature = given.length === expected.length && timingSafeEqual(given, expected);

  return hasCorrectSignature && Number(expiresAt) > now;
}

/**
 * Replaces the session cookie in a header value, because a screenshot of the page must not give a session to its reader.
 *
 * @param value A request header value.
 * @returns The value with no session token.
 *
 * @example
 * hideSessionCookie("theme=dark; sysdump_session=1765152000000.c2ln"); // "theme=dark; sysdump_session=[redacted]"
 */
function hideSessionCookie(value: string): string {
  return value.replace(new RegExp(`${SESSION_COOKIE}=[^;]*`, "g"), `${SESSION_COOKIE}=${REDACTED}`);
}

/**
 * Returns the protocol that the client used, as the proxy in front of the server reports it.
 *
 * @param request The request.
 * @returns `https`, `http`, or an empty string if no proxy set the `x-forwarded-proto` header.
 *
 * @example
 * getForwardedProto(request); // "https" on a platform that ends TLS at its proxy
 */
function getForwardedProto(request: IncomingMessage): string {
  const [first = ""] = String(request.headers["x-forwarded-proto"] ?? "").split(",");

  return first.trim().toLowerCase();
}

/**
 * Examines if a request can carry the password. HTTPS is safe. Plain HTTP is safe only on the local computer.
 *
 * @param request The request.
 * @returns `true` if the request came through HTTPS, came to a localhost name, or `SYSDUMP_ALLOW_HTTP` is `1`.
 *
 * @example
 * if (!hasSafeTransport(request)) {
 *   // Send status 403.
 * }
 */
function hasSafeTransport(request: IncomingMessage): boolean {
  if (allowsHttp) {
    return true;
  }

  const forwardedProto = getForwardedProto(request);

  if (forwardedProto) {
    return forwardedProto === "https";
  }

  const hostUrl = `http://${request.headers.host}`;

  return URL.canParse(hostUrl) && LOCAL_HOSTNAMES.has(new URL(hostUrl).hostname);
}

/**
 * Sends the sign-in page. The page holds no data about the host.
 *
 * @param response The response.
 * @param options The status code, and the error message if the last attempt failed.
 * @returns Nothing.
 *
 * @example
 * sendSignInPage(response, { status: 401 });
 */
function sendSignInPage(response: ServerResponse, { status, message }: SendSignInPageOptions): void {
  const headers = { "content-type": "text/html; charset=utf-8", "content-security-policy": assets.signIn.csp };

  response.writeHead(status, headers).end(renderSignInPage(message));
}

/**
 * Renders the sign-in page. The error line is always in the page, so the form has the same position with and without a message.
 *
 * @param message The error message, or `undefined` for the first view.
 * @returns The HTML document.
 *
 * @example
 * const html = renderSignInPage("The password is incorrect.");
 */
function renderSignInPage(message?: string): string {
  const invalid = message ? ` aria-invalid="true"` : "";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>Sign in</title>
${assets.signIn.head}
</head>
<body class="vbg-report">
<main class="vbg-custom-sign-in">
<form method="post" action="${SIGN_IN_PATH}" class="vbg-custom-sign-in-form">
<h1 class="vbg-heading-24">Sign in</h1>
<input type="text" name="username" autocomplete="username" value="sysdump" hidden>
<div class="vbg-field">
<label class="vbg-label" for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required autofocus aria-describedby="sign-in-error"${invalid}>
<div class="vbg-custom-sign-in-status"><p id="sign-in-error" class="vbg-error" role="alert">${escapeHtml(message ?? "")}</p></div>
</div>
<button class="vbg-button" type="submit" data-variant="primary">Sign in</button>
</form>
</main>
</body>
</html>
`;
}

// Styles and fonts

interface Asset {
  type: string;
  body: string | Buffer;
}

interface Assets {
  head: string;
  files: Map<string, Asset>;
  signIn: SignInAssets;
}

/** The styles of the sign-in page. The page cannot use `files`, because each file needs a session. */
interface SignInAssets {
  head: string;
  csp: string;
}

/**
 * Downloads the brand stylesheet and the Latin Geist fonts once at startup, and serves them from this server.
 * A same-origin stylesheet in <head> blocks the first paint, and preloaded fonts with `font-display: block` do not swap,
 * so the page shows no flash of unstyled text. If the download fails, the page links to the remote files.
 */
async function loadAssets(): Promise<Assets> {
  try {
    const [brandCss, fontsCss] = await Promise.all([fetchText(BRAND_CSS_URL), fetchText(FONTS_CSS_URL, BROWSER_USER_AGENT)]);
    const faces = [...fontsCss.matchAll(/\/\* latin \*\/\s*(@font-face\s*\{[^}]*\})/g)].map((match) => match[1] ?? "");
    const fonts = await Promise.all(faces.map(downloadFontFace));
    const files = new Map<string, Asset>();

    fonts.forEach((font) => files.set(font.path, { type: "font/woff2", body: font.body }));

    const css = [...fonts.map((font) => font.face), brandCss, PAGE_CSS].join("\n");
    files.set("/style.css", { type: "text/css; charset=utf-8", body: css });

    const preloads = fonts.map((font) => `<link rel="preload" href="${font.path}" as="font" type="font/woff2" crossorigin>`);

    // The sign-in page holds its styles and its font inline, so a client with no session makes no other request.
    const sans = fonts.find((font) => font.face.includes("'Geist'"));
    const sansFace = sans ? sans.face.replace(sans.path, `data:font/woff2;base64,${sans.body.toString("base64")}`) : "";
    const signInCss = [sansFace, brandCss, SIGN_IN_CSS].join("\n");
    const signIn = { head: `<style>${signInCss}</style>`, csp: buildSignInCsp(hashStyle(signInCss), "data:") };

    return { head: [...preloads, `<link rel="stylesheet" href="/style.css">`].join("\n"), files, signIn };
  } catch (error) {
    console.warn(`Cannot download the styles, so the page links to the remote files: ${String(error)}`);

    const head = `${REMOTE_LINKS}\n<style>${SIGN_IN_CSS}</style>`;
    const csp = buildSignInCsp(`https://vercel.com https://fonts.googleapis.com ${hashStyle(SIGN_IN_CSS)}`, "https://fonts.gstatic.com");

    return { head: REMOTE_HEAD, files: new Map(), signIn: { head, csp } };
  }
}

/**
 * Builds the content security policy of the sign-in page. The policy permits no script, and no source that the page does not use.
 *
 * @param styleSources The permitted style sources.
 * @param fontSources The permitted font sources.
 * @returns The `Content-Security-Policy` header value.
 *
 * @example
 * const csp = buildSignInCsp(hashStyle(css), "data:");
 */
function buildSignInCsp(styleSources: string, fontSources: string): string {
  return `default-src 'none'; style-src ${styleSources}; font-src ${fontSources}; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`;
}

/**
 * Hashes the content of an inline `<style>` element, so the policy permits only this content.
 *
 * @param css The exact text between the `<style>` tags.
 * @returns The hash source for a `style-src` directive.
 *
 * @example
 * hashStyle("body { margin: 0 }"); // "'sha256-...'"
 */
function hashStyle(css: string): string {
  return `'sha256-${createHash("sha256").update(css).digest("base64")}'`;
}

async function downloadFontFace(face: string): Promise<{ path: string; face: string; body: Buffer }> {
  const url = face.match(/url\((https:[^)]+\.woff2)\)/)?.[1];

  if (!url) {
    throw new Error("A @font-face rule has no woff2 URL");
  }

  const response = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });

  if (!response.ok) {
    throw new Error(`${url} returned ${response.status}`);
  }

  const path = `/fonts/${url.split("/").pop()}`;

  return { path, face: face.replace(url, path), body: Buffer.from(await response.arrayBuffer()) };
}

async function fetchText(url: string, userAgent?: string): Promise<string> {
  const headers: Record<string, string> = {};

  if (userAgent) {
    headers["user-agent"] = userAgent;
  }

  const response = await fetch(url, { headers, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });

  if (!response.ok) {
    throw new Error(`${url} returned ${response.status}`);
  }

  return response.text();
}

// Routes

/**
 * Sends the snapshot as the HTML page, or as JSON if the client asks for JSON and not for HTML.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendSnapshot({ request, response, url, requestNumber });
 */
async function sendSnapshot(context: RouteContext): Promise<void> {
  const accept = context.request.headers.accept ?? "";
  const wantsJson = accept.includes("application/json") && !accept.includes("text/html");

  if (wantsJson) {
    await sendJson(context);
    return;
  }

  const snapshot = await collectSystemSnapshot(context.requestNumber);
  const sections = buildSections(context.request.headers, snapshot);
  const isRedacted = isRedactedView(context.url);
  const html = renderPage(isRedacted ? redactSections(sections) : sections, snapshot);

  context.response.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html);
}

/**
 * Sends the snapshot as JSON, so that a script can compare 2 runtimes.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendJson({ request, response, url, requestNumber });
 */
async function sendJson({ request, response, url, requestNumber }: RouteContext): Promise<void> {
  const snapshot = await collectSystemSnapshot(requestNumber);
  const sections = buildSections(request.headers, snapshot);
  const isRedacted = isRedactedView(url);
  const body = toJsonSnapshot(isRedacted ? redactSections(sections) : sections, snapshot, { isRedacted });

  response.writeHead(200, { "content-type": "application/json; charset=utf-8" }).end(`${JSON.stringify(body, null, 2)}\n`);
}

/** The JSON form of the snapshot. Each section is an object, so that `jq` and `diff` can address one value by its key. */
interface JsonSnapshot {
  /** Changes when a key gets a new name or a new meaning. */
  schemaVersion: number;
  collectedAt: string;
  /** `true` if the secret values show as `[redacted]`. */
  redacted: boolean;
  sections: Record<string, Record<string, JsonValue>>;
}

/** The options of `toJsonSnapshot`. */
interface ToJsonSnapshotOptions {
  isRedacted: boolean;
}

/**
 * Converts the sections to the JSON form. A row with no source gives `null`.
 *
 * @param sections The sections of the page.
 * @param snapshot The system data for this request.
 * @param options The view of the sections.
 * @returns The JSON snapshot.
 *
 * @example
 * const body = toJsonSnapshot(buildSections(request.headers, snapshot), snapshot, { isRedacted: false });
 * body.sections.memory.total; // 17179869184
 */
function toJsonSnapshot(sections: Section[], snapshot: SystemSnapshot, { isRedacted }: ToJsonSnapshotOptions): JsonSnapshot {
  const entries = sections.map((section) => {
    const keys = toJsonKeys(section);
    const values = section.rows.map((row, index): [string, JsonValue] => [keys[index] ?? row.label, toJsonValue(row)]);

    return [section.id, Object.fromEntries(values)];
  });

  return { schemaVersion: JSON_SCHEMA_VERSION, collectedAt: snapshot.collectedAt, redacted: isRedacted, sections: Object.fromEntries(entries) };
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
 * const shared = redactSections(buildSections(request.headers, snapshot));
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
 * Sends the redacted snapshot as Markdown, so that a person can paste it into an issue or a chat.
 * This route gives the redacted view for each request, because its purpose is to share the text.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendMarkdown(context); // GET /markdown
 */
async function sendMarkdown({ request, response, requestNumber }: RouteContext): Promise<void> {
  const snapshot = await collectSystemSnapshot(requestNumber);
  const sections = redactSections(buildSections(request.headers, snapshot));

  response.writeHead(200, { "content-type": "text/markdown; charset=utf-8" }).end(renderMarkdown(sections, snapshot));
}

/**
 * Renders the sections as a Markdown document with one table for each section.
 *
 * @param sections The sections. The caller redacts them first.
 * @param snapshot The system data for this request.
 * @returns The Markdown text.
 *
 * @example
 * const markdown = renderMarkdown(redactSections(sections), snapshot);
 */
function renderMarkdown(sections: Section[], snapshot: SystemSnapshot): string {
  const intro = `# System dump\n\nCollected at ${snapshot.collectedAt} from instance ${instance.id}. Secret values show as ${REDACTED}.`;
  const tables = sections.map((section) => {
    const rows = section.rows.map((row) => `| ${toMarkdownCode(row.label)} | ${row.value && !row.isAbsent ? toMarkdownCode(row.value) : row.value || "Empty string"} |`);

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

// Limit probes

/** The limits of an integer query parameter. */
interface IntegerParameter {
  name: string;
  fallback: number;
  min: number;
  max: number;
}

/**
 * Sends a JSON body.
 *
 * @param response The response.
 * @param status The status code.
 * @param body The value to send.
 * @returns Nothing.
 *
 * @example
 * sendJsonBody(response, 200, { sleptMs: 1000 });
 */
function sendJsonBody(response: ServerResponse, status: number, body: JsonValue): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8" }).end(`${JSON.stringify(body, null, 2)}\n`);
}

/**
 * Reads an integer query parameter. If the value is not an integer in the limits, the function sends status 400.
 * The function does not change a value to make it fit, because a probe result for a different value than the request is misleading.
 *
 * @param context The request, the response, and the URL.
 * @param parameter The name, the default, and the limits of the parameter.
 * @returns The value, or `undefined` if the function sent status 400.
 *
 * @example
 * const ms = readIntegerParameter(context, { name: "ms", fallback: 1000, min: 0, max: 900_000 });
 */
function readIntegerParameter({ response, url }: RouteContext, { name, fallback, min, max }: IntegerParameter): number | undefined {
  const text = url.searchParams.get(name);
  const value = text === null ? fallback : Number(text);
  const isValid = Number.isInteger(value) && value >= min && value <= max;

  if (!isValid) {
    sendJsonBody(response, 400, { error: "invalid_parameter", parameter: name, min, max });
    return undefined;
  }

  return value;
}

/**
 * Counts one probe against the rate limit and against the limit of probes at the same time.
 * If a limit is full, the function sends status 429.
 *
 * @param response The response of the probe request.
 * @returns `true` if the probe can run.
 *
 * @example
 * if (!startProbe(response)) {
 *   return;
 * }
 */
function startProbe(response: ServerResponse): boolean {
  const now = Date.now();
  const retryAfterSeconds = takeProbeSlot(now);

  if (retryAfterSeconds !== undefined) {
    response.setHeader("retry-after", retryAfterSeconds);
    sendJsonBody(response, 429, { error: "rate_limited", retryAfterSeconds, maxProbesPerMinute: MAX_PROBES, maxActiveProbes: MAX_ACTIVE_PROBES });
    return false;
  }

  response.once("close", endProbe);

  return true;
}

/**
 * Takes one slot of the probe limits.
 *
 * @param now The current time in milliseconds.
 * @returns `undefined` if the probe can run, or the seconds to wait before the next attempt.
 *
 * @example
 * const retryAfterSeconds = takeProbeSlot(Date.now()); // undefined
 */
function takeProbeSlot(now: number): number | undefined {
  if (probes.active >= MAX_ACTIVE_PROBES) {
    return 1;
  }

  if (!takeSlot(probes, MAX_PROBES, PROBE_WINDOW_MS, now)) {
    return Math.ceil((probes.windowStart + PROBE_WINDOW_MS - now) / 1000);
  }

  probes.active += 1;

  return undefined;
}

/**
 * Releases the slot of a probe that ended.
 *
 * @returns Nothing.
 *
 * @example
 * response.once("close", endProbe);
 */
function endProbe(): void {
  probes.active -= 1;
}

/**
 * Waits for the requested time, then sends the response. The probe finds the maximum duration that the platform permits for one request.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendSleepProbe(context); // GET /sleep?ms=30000
 */
async function sendSleepProbe(context: RouteContext): Promise<void> {
  const requestedMs = readIntegerParameter(context, { name: "ms", fallback: 1000, min: 0, max: MAX_SLEEP_MS });

  if (requestedMs === undefined || !startProbe(context.response)) {
    return;
  }

  const start = performance.now();
  const isComplete = await waitFor(requestedMs, context.response);

  if (isComplete) {
    sendJsonBody(context.response, 200, { requestedMs, sleptMs: Math.round(performance.now() - start), maxMs: MAX_SLEEP_MS });
  }
}

/**
 * Waits for a time, but stops when the client closes the connection, so that a closed request holds no timer.
 *
 * @param ms The time to wait in milliseconds.
 * @param response The response of the request.
 * @returns `true` if the full time passed, `false` if the client closed the connection first.
 *
 * @example
 * const isComplete = await waitFor(1000, response);
 */
async function waitFor(ms: number, response: ServerResponse): Promise<boolean> {
  const controller = new AbortController();
  const abort = () => controller.abort();

  response.once("close", abort);

  try {
    await sleep(ms, undefined, { signal: controller.signal });

    return true;
  } catch {
    return false;
  } finally {
    response.off("close", abort);
  }
}

/**
 * Sends one line at each interval, so that a client can see if the platform streams the response or holds it until the end.
 * Each line is a JSON object with the chunk number and the time of the write.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendStreamProbe(context); // GET /stream?ms=5000&interval=500
 */
async function sendStreamProbe(context: RouteContext): Promise<void> {
  const durationMs = readIntegerParameter(context, { name: "ms", fallback: 5000, min: 0, max: MAX_STREAM_MS });

  if (durationMs === undefined) {
    return;
  }

  const intervalMs = readIntegerParameter(context, { name: "interval", fallback: 500, min: MIN_STREAM_INTERVAL_MS, max: MAX_STREAM_INTERVAL_MS });

  if (intervalMs === undefined || !startProbe(context.response)) {
    return;
  }

  const { response } = context;
  const chunkCount = Math.floor(durationMs / intervalMs) + 1;
  const start = performance.now();

  response.writeHead(200, { "content-type": "text/plain; charset=utf-8" });

  // The array has one entry for each chunk. The loop writes one chunk, then waits, so that the writes are in sequence.
  for (const chunk of Array.from({ length: chunkCount }, (_value, index) => index)) {
    response.write(`${JSON.stringify({ chunk: chunk + 1, of: chunkCount, elapsedMs: Math.round(performance.now() - start) })}\n`);

    const isLast = chunk === chunkCount - 1;

    if (isLast || !(await waitFor(intervalMs, response))) {
      break;
    }
  }

  response.end();
}

/**
 * Sends a body of the requested size, so that a client can find the maximum response size that the platform permits.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendSizeProbe(context); // GET /size?bytes=5000000
 */
async function sendSizeProbe(context: RouteContext): Promise<void> {
  const bytes = readIntegerParameter(context, { name: "bytes", fallback: 1024 * 1024, min: 0, max: MAX_SIZE_BYTES });

  if (bytes === undefined || !startProbe(context.response)) {
    return;
  }

  context.response.writeHead(200, { "content-type": "application/octet-stream", "content-length": bytes });

  try {
    // The pipeline waits for the client between the chunks, so the server holds one chunk in memory, not the full body.
    await pipeline(Readable.from(fillerChunks(bytes)), context.response);
  } catch {
    // The client closed the connection before the end of the body. The probe has no more work.
  }
}

/**
 * Gives the chunks of a body of zero bytes. Each chunk is a view of the same buffer.
 *
 * @param bytes The size of the body.
 * @returns A generator of the chunks.
 *
 * @example
 * [...fillerChunks(70_000)].map((chunk) => chunk.length); // [65536, 4464]
 */
function* fillerChunks(bytes: number): Generator<Buffer> {
  for (let remaining = bytes; remaining > 0; remaining -= FILLER.length) {
    yield remaining >= FILLER.length ? FILLER : FILLER.subarray(0, remaining);
  }
}

/**
 * Handles a WebSocket upgrade request for `/ws`. The probe sends each text message back to the client.
 * The server has no WebSocket library, so this function does the handshake of RFC 6455 and reads small frames only.
 *
 * @param request The upgrade request.
 * @param socket The connection.
 * @returns Nothing.
 *
 * @example
 * server.on("upgrade", upgradeToWebSocket);
 */
function upgradeToWebSocket(request: IncomingMessage, socket: Duplex): void {
  instance.requestCount += 1;
  instance.firstRequestAt ||= Date.now();

  const status = getUpgradeRefusal(request);

  if (status !== undefined) {
    socket.end(`HTTP/1.1 ${status} Refused\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n`);
    return;
  }

  const accept = createHash("sha1").update(`${request.headers["sec-websocket-key"]}${WEBSOCKET_GUID}`).digest("base64");
  const state: WebSocketState = { pending: Buffer.alloc(0), messageCount: 0 };

  // The timer closes a connection that stays open, so that one client cannot hold a probe slot.
  const timer = setTimeout(() => closeWebSocket(socket, WEBSOCKET_CLOSE_POLICY), MAX_WEBSOCKET_MS);

  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  socket.on("error", () => socket.destroy());
  socket.once("close", () => {
    clearTimeout(timer);
    endProbe();
  });
  socket.on("data", (data: Buffer) => {
    state.pending = Buffer.concat([state.pending, data]);
    state.pending = readWebSocketFrames(socket, state);
  });
}

/**
 * Examines an upgrade request. The checks are the same as for a GET route: transport, session, route, and probe limits.
 *
 * @param request The upgrade request.
 * @returns The status code of the refusal, or `undefined` if the server accepts the upgrade.
 *
 * @example
 * const status = getUpgradeRefusal(request); // 401 for a request with no session
 */
function getUpgradeRefusal(request: IncomingMessage): number | undefined {
  if (!hasSafeTransport(request)) {
    return 403;
  }

  if (!hasSession(request.headers.cookie, Date.now())) {
    return 401;
  }

  const path = new URL(request.url ?? "/", "http://localhost").pathname;

  if (path !== WEBSOCKET_PATH) {
    return 404;
  }

  // If a page of a different origin opens the socket, refuse the request, because a browser sends no preflight for a WebSocket.
  const origin = request.headers.origin;
  const isFromOtherOrigin = origin !== undefined && (!URL.canParse(origin) || new URL(origin).host !== request.headers.host);

  if (isFromOtherOrigin) {
    return 403;
  }

  const isWebSocketRequest = request.headers.upgrade?.toLowerCase() === "websocket" && Boolean(request.headers["sec-websocket-key"]);

  if (!isWebSocketRequest) {
    return 400;
  }

  if (takeProbeSlot(Date.now()) !== undefined) {
    return 429;
  }

  return undefined;
}

/** The data of one WebSocket connection. */
interface WebSocketState {
  /** The bytes that came from the client and are not a complete frame yet. */
  pending: Buffer;
  messageCount: number;
}

/**
 * Reads each complete frame in the buffer and answers it: a text frame gets the same text, a ping gets a pong, a close frame ends the connection.
 *
 * @param socket The connection.
 * @param state The data of the connection. The function increases the message count.
 * @returns The bytes that are not a complete frame yet.
 *
 * @example
 * state.pending = readWebSocketFrames(socket, state);
 */
function readWebSocketFrames(socket: Duplex, state: WebSocketState): Buffer {
  const { pending } = state;
  const [first, second] = pending;

  if (first === undefined || second === undefined) {
    return pending;
  }

  const opcode = first & 0x0f;
  const isMasked = (second & 0x80) !== 0;
  const length = second & 0x7f;

  // A client must mask each frame. A length above 125 needs the extended length field, which this probe does not read.
  const isTooLarge = length > MAX_WEBSOCKET_PAYLOAD_BYTES;

  if (!isMasked || isTooLarge) {
    closeWebSocket(socket, isTooLarge ? WEBSOCKET_CLOSE_TOO_LARGE : WEBSOCKET_CLOSE_PROTOCOL);
    return Buffer.alloc(0);
  }

  const frameLength = 2 + 4 + length;

  if (pending.length < frameLength) {
    return pending;
  }

  const mask = pending.subarray(2, 6);
  const payload = Buffer.from(pending.subarray(6, frameLength).map((byte, index) => byte ^ (mask[index % 4] ?? 0)));

  state.messageCount += 1;

  const isOverLimit = state.messageCount > MAX_WEBSOCKET_MESSAGES;
  const isText = opcode === WEBSOCKET_OPCODE_TEXT;
  const isPing = opcode === WEBSOCKET_OPCODE_PING;

  if (isOverLimit || (!isText && !isPing)) {
    // A close frame from the client, a frame type that the probe does not read, or too many messages: end the connection.
    closeWebSocket(socket, isOverLimit ? WEBSOCKET_CLOSE_POLICY : WEBSOCKET_CLOSE_NORMAL);
    return Buffer.alloc(0);
  }

  socket.write(Buffer.concat([Buffer.from([0x80 | (isPing ? WEBSOCKET_OPCODE_PONG : WEBSOCKET_OPCODE_TEXT), payload.length]), payload]));

  state.pending = pending.subarray(frameLength);

  return readWebSocketFrames(socket, state);
}

/**
 * Sends a close frame and ends the connection.
 *
 * @param socket The connection.
 * @param code The WebSocket close code.
 * @returns Nothing.
 *
 * @example
 * closeWebSocket(socket, 1000);
 */
function closeWebSocket(socket: Duplex, code: number): void {
  // Stop the frame reader, because the server must write nothing after the close frame.
  socket.removeAllListeners("data");
  socket.end(Buffer.from([0x80 | WEBSOCKET_OPCODE_CLOSE, 2, code >> 8, code & 0xff]));
}

// Outbound probes

/** One HTTPS target of the outbound network probe. */
interface NetworkTarget {
  /** The key of the target in the JSON output of the probe. */
  id: string;
  /** The label of the row on the page. */
  label: string;
  url: string;
  /** The key of the egress address that the target reports, if the target reports the address of the client. */
  egress?: "ipv4" | "ipv6";
}

/** The result of one timed HTTPS request. Each time is in milliseconds, and `null` if the request did not reach that step. */
interface TimedRequest {
  ok: boolean;
  status: number | null;
  /** The error code, such as `ENETUNREACH`, or `timeout`. */
  error: string | null;
  remoteAddress: string | null;
  /** `null` also for a URL with an IP address, because such a request needs no DNS lookup. */
  dnsMs: number | null;
  connectMs: number | null;
  tlsMs: number | null;
  firstByteMs: number | null;
  totalMs: number;
  /** The `Date` response header. */
  date: string | null;
  /** The clock time of this host when the response headers arrived, in milliseconds. */
  receivedAt: number | null;
  /** The start of the response body. */
  body: string;
}

/**
 * Sends one HTTPS request on a new connection and measures each step.
 *
 * @param url The URL of the target.
 * @returns The result. The promise does not reject: a failure gives `ok: false` and the error code.
 *
 * @example
 * const result = await timeRequest("https://1.1.1.1/cdn-cgi/trace");
 * result.totalMs; // 48
 */
function timeRequest(url: string): Promise<TimedRequest> {
  const start = performance.now();
  const elapsed = () => Math.round(performance.now() - start);
  const result: TimedRequest = { ok: false, status: null, error: null, remoteAddress: null, dnsMs: null, connectMs: null, tlsMs: null, firstByteMs: null, totalMs: 0, date: null, receivedAt: null, body: "" };

  return new Promise((resolve) => {
    // A new connection for each request, so that the times include the TCP and the TLS handshake.
    const outgoing = httpsRequest(url, { agent: false, signal: AbortSignal.timeout(OUTBOUND_TIMEOUT_MS), headers: { "user-agent": "sysdump" } });

    outgoing.on("socket", (socket) => {
      socket.once("lookup", () => {
        result.dnsMs = elapsed();
      });
      socket.once("connect", () => {
        result.connectMs = elapsed() - (result.dnsMs ?? 0);
        result.remoteAddress = socket.remoteAddress ?? null;
      });
      socket.once("secureConnect", () => {
        result.tlsMs = elapsed() - (result.dnsMs ?? 0) - (result.connectMs ?? 0);
      });
    });

    outgoing.on("response", (incoming) => {
      result.receivedAt = Date.now();
      result.firstByteMs = elapsed() - (result.dnsMs ?? 0) - (result.connectMs ?? 0) - (result.tlsMs ?? 0);
      result.status = incoming.statusCode ?? null;
      result.date = incoming.headers.date ?? null;

      incoming.setEncoding("utf8");
      incoming.on("data", (chunk: string) => {
        result.body = `${result.body}${chunk}`.slice(0, MAX_OUTBOUND_BODY_CHARACTERS);
      });
      incoming.on("end", () => resolve({ ...result, ok: true, totalMs: elapsed() }));
    });

    outgoing.on("error", (error) => {
      const isTimeout = error.name === "TimeoutError" || error.name === "AbortError";
      const code = "code" in error && typeof error.code === "string" ? error.code : error.name;

      resolve({ ...result, error: isTimeout ? "timeout" : code, totalMs: elapsed() });
    });

    outgoing.end();
  });
}

/**
 * Formats the result of a timed request as one line for the page.
 *
 * @param result The result of `timeRequest`.
 * @returns The line, such as `Pass in 48 ms (connect 12, TLS 20, first byte 16), status 200`.
 *
 * @example
 * formatTimedRequest(await timeRequest("https://1.1.1.1/cdn-cgi/trace"));
 */
function formatTimedRequest(result: TimedRequest): string {
  if (!result.ok) {
    return `Fail after ${formatCount(result.totalMs)} ms: ${result.error}`;
  }

  const steps = [
    ["DNS", result.dnsMs],
    ["connect", result.connectMs],
    ["TLS", result.tlsMs],
    ["first byte", result.firstByteMs],
  ].filter(([, ms]) => ms !== null);

  return `Pass in ${formatCount(result.totalMs)} ms (${steps.map(([name, ms]) => `${name} ${ms}`).join(", ")}), status ${result.status}`;
}

/** The egress address that a Cloudflare trace response reports. */
interface Egress {
  ip: string;
  /** The Cloudflare data center that received the request, as an airport code. It is near the egress point. */
  dataCenter: string | null;
  country: string | null;
}

/**
 * Reads the egress address from a Cloudflare trace response. The body has one `key=value` pair in each line.
 *
 * @param result The result of a request to a `/cdn-cgi/trace` URL.
 * @returns The egress data, or `null` if the request failed or the body has no address.
 *
 * @example
 * parseEgress(await timeRequest("https://1.1.1.1/cdn-cgi/trace")); // { ip: "203.0.113.7", dataCenter: "SFO", country: "US" }
 */
function parseEgress(result: TimedRequest): Egress | null {
  const fields = new Map(result.body.split("\n").map((line): [string, string] => [line.split("=")[0] ?? "", line.slice(line.indexOf("=") + 1)]));
  const ip = fields.get("ip");

  if (!result.ok || !ip) {
    return null;
  }

  return { ip, dataCenter: fields.get("colo") ?? null, country: fields.get("loc") ?? null };
}

/**
 * Formats an egress address as one line for the page.
 *
 * @param egress The egress data, or `null`.
 * @param result The result of the request that gave the egress data.
 * @returns The line.
 *
 * @example
 * formatEgress({ ip: "203.0.113.7", dataCenter: "SFO", country: "US" }, result); // "203.0.113.7 (Cloudflare data center SFO, country US)"
 */
function formatEgress(egress: Egress | null, result: TimedRequest): string {
  if (!egress) {
    return `No address: the request failed after ${formatCount(result.totalMs)} ms (${result.error ?? `status ${result.status}`})`;
  }

  return `${egress.ip} (Cloudflare data center ${egress.dataCenter}, country ${egress.country})`;
}

/** The result of the DNS lookup of the outbound network probe. */
interface DnsLookup {
  host: string;
  ok: boolean;
  addresses: string[];
  error: string | null;
  ms: number;
}

/**
 * Resolves the DNS probe host with the resolver of the operating system, and measures the time.
 *
 * @returns The result. The promise does not reject.
 *
 * @example
 * const dns = await timeDnsLookup(); // { host: "www.google.com", ok: true, addresses: ["142.250.72.196"], error: null, ms: 12 }
 */
async function timeDnsLookup(): Promise<DnsLookup> {
  const start = performance.now();
  const elapsed = () => Math.round(performance.now() - start);

  try {
    // A lookup has no cancel function, so the timeout wins the race and the lookup ends by itself later.
    const addresses = await Promise.race([lookup(DNS_PROBE_HOST, { all: true }), sleep(OUTBOUND_TIMEOUT_MS).then(() => Promise.reject(new Error("timeout")))]);

    return { host: DNS_PROBE_HOST, ok: true, addresses: addresses.map((entry) => entry.address), error: null, ms: elapsed() };
  } catch (error) {
    const code = error instanceof Error && "code" in error ? String(error.code) : String(error instanceof Error ? error.message : error);

    return { host: DNS_PROBE_HOST, ok: false, addresses: [], error: code, ms: elapsed() };
  }
}

/**
 * Runs the outbound network probe: the egress addresses, IPv4 and IPv6 reach, a DNS lookup, and the latency to each target.
 * The requests leave the host, so the server sends them only for this route.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendNetworkProbe(context); // GET /network
 */
async function sendNetworkProbe({ response }: RouteContext): Promise<void> {
  if (!startProbe(response)) {
    return;
  }

  const start = performance.now();
  const ranAt = new Date().toISOString();
  const [dns, ...results] = await Promise.all([timeDnsLookup(), ...NETWORK_TARGETS.map((target) => timeRequest(target.url))]);
  const egressOf = (family: "ipv4" | "ipv6") => {
    const index = NETWORK_TARGETS.findIndex((target) => target.egress === family);
    const result = results[index];

    return result ? { egress: parseEgress(result), result } : undefined;
  };
  const [ipv4, ipv6] = [egressOf("ipv4"), egressOf("ipv6")];

  const targets = NETWORK_TARGETS.map((target, index): [string, JsonValue] => {
    const { body: _body, date: _date, receivedAt: _receivedAt, ...timing } = results[index] ?? { ok: false, error: "not run" };

    return [target.id, { url: target.url, ...timing }];
  });

  // The page shows one line for each row. The keys are the probe names of the rows.
  const rows: Record<string, string> = {
    egressIpv4: ipv4 ? formatEgress(ipv4.egress, ipv4.result) : "Not run",
    egressIpv6: ipv6 ? formatEgress(ipv6.egress, ipv6.result) : "Not run",
    dns: dns.ok ? `Pass in ${formatCount(dns.ms)} ms: ${dns.addresses.length} addresses for ${dns.host}, the first is ${dns.addresses[0]}` : `Fail after ${formatCount(dns.ms)} ms: ${dns.error}`,
  };

  NETWORK_TARGETS.forEach((target, index) => {
    const result = results[index];

    if (result) {
      rows[target.id] = formatTimedRequest(result);
    }
  });

  sendJsonBody(response, 200, {
    ranAt,
    durationMs: Math.round(performance.now() - start),
    timeoutMs: OUTBOUND_TIMEOUT_MS,
    resolvers: getServers(),
    egress: { ipv4: ipv4?.egress ? { ...ipv4.egress } : null, ipv6: ipv6?.egress ? { ...ipv6.egress } : null },
    dns: { ...dns },
    targets: Object.fromEntries(targets),
    rows,
  });
}

/**
 * Runs the clock probe: compares the clock of this host with the `Date` header of one HTTPS response.
 * The header has a resolution of 1 s, so the result has an accuracy of 0.5 s plus half of the response time.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendClockProbe(context); // GET /clock
 */
async function sendClockProbe({ response }: RouteContext): Promise<void> {
  if (!startProbe(response)) {
    return;
  }

  const ranAt = new Date().toISOString();
  const result = await timeRequest(CLOCK_URL);
  const remoteMs = result.date === null ? Number.NaN : Date.parse(result.date);
  const hasDate = result.ok && result.receivedAt !== null && !Number.isNaN(remoteMs);

  if (!hasDate || result.receivedAt === null) {
    const error = result.error ?? "no Date header";

    sendJsonBody(response, 200, { ranAt, target: CLOCK_URL, ok: false, error, skewMs: null, accuracyMs: null, remoteDate: result.date, rows: { clockSkew: `Fail after ${formatCount(result.totalMs)} ms: ${error}` } });
    return;
  }

  // The remote host wrote the header between the send of the request and the first byte, so the middle of that time is the best estimate.
  // The header drops the milliseconds, so the middle of the second is the best estimate of the remote time.
  const halfResponseMs = (result.firstByteMs ?? 0) / 2;
  const skewMs = Math.round(result.receivedAt - halfResponseMs - (remoteMs + 500));
  const accuracyMs = Math.round(500 + halfResponseMs);
  const direction = skewMs >= 0 ? "ahead of" : "behind";
  const host = new URL(CLOCK_URL).host;
  const isInAccuracy = Math.abs(skewMs) <= accuracyMs;
  const text = isInAccuracy
    ? `No skew found: ${formatCount(Math.abs(skewMs))} ms ${direction} ${host}, which is in the accuracy of ${formatCount(accuracyMs)} ms`
    : `${formatCount(Math.abs(skewMs))} ms ${direction} ${host} (accuracy ${formatCount(accuracyMs)} ms)`;

  sendJsonBody(response, 200, { ranAt, target: CLOCK_URL, ok: true, error: null, skewMs, accuracyMs, remoteDate: result.date, rows: { clockSkew: text } });
}

// Page rendering

/**
 * Builds the sections that the page and the JSON output show, in the order of the page.
 *
 * @param headers The request headers.
 * @param snapshot The system data for this request.
 * @returns The sections.
 *
 * @example
 * const sections = buildSections(request.headers, await collectSystemSnapshot(1));
 */
function buildSections(headers: IncomingHttpHeaders, snapshot: SystemSnapshot): Section[] {
  const headerRows: Row[] = Object.entries(headers)
    .map(([label, value]) => ({ label, value: hideSessionCookie(Array.isArray(value) ? value.join(", ") : (value ?? "")) }))
    .sort((a, b) => a.label.localeCompare(b.label));

  return [
    { id: "headers", title: "Headers", keyLabel: "Header", rows: headerRows, mono: true },
    { id: "env", title: "Environment", keyLabel: "Variable", rows: snapshot.env, mono: true },
    { id: "instance", title: "Instance", keyLabel: "Field", rows: snapshot.instance, mono: false },
    { id: "os", title: "OS", keyLabel: "Field", rows: snapshot.os, mono: false },
    { id: "kernel", title: "Kernel", keyLabel: "Field", rows: snapshot.uname, mono: false },
    { id: "cpu", title: "CPU", keyLabel: "CPU", rows: snapshot.cpu.cores, mono: true },
    { id: "memory", title: "Memory", keyLabel: "Measure", rows: snapshot.memory, mono: false },
    { id: "filesystem", title: "Filesystem", keyLabel: "Path", rows: snapshot.filesystem, mono: true },
    { id: "container", title: "Container", keyLabel: "Field", rows: snapshot.container, mono: false },
    { id: "security", title: "Security", keyLabel: "Field", rows: snapshot.security, mono: false },
    { id: "network", title: "Network", keyLabel: "Interface", rows: snapshot.network, mono: true },
    { id: "clock", title: "Clock", keyLabel: "Field", rows: snapshot.clock, mono: false },
    { id: "process", title: "Process", keyLabel: "Field", rows: snapshot.process, mono: false },
    { id: "runtime", title: "Runtime", keyLabel: "Field", rows: snapshot.runtime, mono: false },
    { id: "versions", title: "Versions", keyLabel: "Component", rows: snapshot.versions, mono: true },
    { id: "binaries", title: "Binaries", keyLabel: "Program", rows: snapshot.binaries, mono: true },
  ];
}

/**
 * Renders the full HTML page. Every value goes through `escapeHtml`, because headers and environment values can hold markup.
 *
 * @param sections The sections of the page.
 * @param snapshot The system data for this request.
 * @returns The HTML document.
 *
 * @example
 * response.end(renderPage(buildSections(request.headers, snapshot), snapshot));
 */
function renderPage(sections: Section[], snapshot: SystemSnapshot): string {
  const osName = findRow(snapshot.os, ["PRETTY_NAME", "ProductName"]);
  const osVersion = findRow(snapshot.os, ["ProductVersion"]);
  const osLabel = [osName, osVersion].filter(Boolean).join(" ") || os.platform();

  // Without a cgroup limit, constrainedMemory() returns 0 or a value near 2^64, so only a value below the host total is a real limit.
  const constrainedMemory = process.constrainedMemory();
  const memoryLimit = constrainedMemory > 0 && constrainedMemory < snapshot.memoryTotal ? constrainedMemory : 0;

  const stats = [
    renderStat("OS", osLabel, os.hostname(), true),
    renderStat("CPUs", String(snapshot.cpu.count), snapshot.cpu.model, false),
    renderStat("Memory", formatBytes(memoryLimit || snapshot.memoryTotal), memoryLimit ? "Limit for this process" : "Total on the host", false),
    renderStat("Node.js", process.versions.node, `${os.type()} ${os.machine()}`, false),
  ];

  const nav = sections.map((section) => `<a href="#${section.id}">${section.title}</a>`).join("");

  return `<!doctype html>
<html lang="en" style="color-scheme: dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>System dump</title>
${assets.head}
</head>
<body class="vbg-report" data-theme="dark">
<div class="vbg-shell">
<a class="vbg-skip-link" href="#main">Skip to content</a>
<main id="main">
<section class="vbg-opening">
<div class="vbg-opening-claim">
<h1 class="vbg-title">System dump</h1>
<nav aria-label="Sections" class="vbg-custom-nav">${nav}</nav>
</div>
<div class="vbg-opening-proof"><div class="vbg-stat-strip">${stats.join("")}</div></div>
</section>
${sections.map(renderSection).join("\n")}
</main>
</div>
</body>
</html>
`;
}

interface Section {
  id: string;
  title: string;
  keyLabel: string;
  rows: Row[];
  mono: boolean;
}

function renderStat(label: string, value: string, detail: string, monoDetail: boolean): string {
  const detailClass = monoDetail ? "vbg-stat-detail vbg-mono vbg-custom-fit" : "vbg-stat-detail vbg-custom-fit";

  return `<div class="vbg-stat">
<p class="vbg-stat-label">${escapeHtml(label)}</p>
<p class="vbg-stat-value vbg-custom-fit" title="${escapeHtml(value)}">${escapeHtml(value)}</p>
<p class="${detailClass}" title="${escapeHtml(detail)}">${escapeHtml(detail)}</p>
</div>`;
}

function renderSection({ id, title, keyLabel, rows, mono }: Section): string {
  const valueClass = mono ? "vbg-custom-value vbg-mono" : "vbg-custom-value";
  const keyClass = mono ? "vbg-custom-key vbg-mono" : "vbg-custom-key";
  const rowIds = toRowIds(id, rows);

  const body = rows
    .map((row, index) => {
      const rowId = rowIds[index] ?? "";
      const value = renderValue(row);

      return `<tr id="${rowId}" class="vbg-custom-row"><th scope="row" class="${keyClass}"><a href="#${rowId}" class="vbg-custom-anchor">${escapeHtml(row.label)}</a></th><td class="${valueClass}">${value}</td></tr>`;
    })
    .join("\n");

  return `<section id="${id}" class="vbg-section vbg-custom-section" aria-labelledby="${id}-title">
<div class="vbg-flow">
<h2 id="${id}-title" class="vbg-heading-24"><a href="#${id}" class="vbg-custom-anchor">${title}</a></h2>
<div class="vbg-table-wrap">
<table class="vbg-custom-table">
<caption class="vbg-visually-hidden">${title}, ${rows.length} rows</caption>
<colgroup><col class="vbg-custom-key-col"><col></colgroup>
<thead class="vbg-visually-hidden"><tr><th scope="col">${keyLabel}</th><th scope="col">Value</th></tr></thead>
<tbody>
${body}
</tbody>
</table>
</div>
</div>
</section>`;
}

/**
 * Renders the value of a row. An empty value and an absent value get the secondary style, so that a reader sees that the text is not data.
 *
 * @param row The row.
 * @returns The HTML of the value.
 *
 * @example
 * renderValue({ label: "Total", value: "16.00 GiB", hint: "17,179,869,184 bytes" }); // '<span title="17,179,869,184 bytes">16.00 GiB</span>'
 */
function renderValue(row: Row): string {
  if (!row.value) {
    return `<span class="vbg-custom-empty">Empty string</span>`;
  }

  if (row.isAbsent) {
    return `<span class="vbg-custom-empty">${escapeHtml(row.value)}</span>`;
  }

  if (row.hint) {
    return `<span title="${escapeHtml(row.hint)}">${escapeHtml(row.value)}</span>`;
  }

  return escapeHtml(row.value);
}

function findRow(rows: Row[], labels: string[]): string | undefined {
  return rows.find((row) => labels.includes(row.label))?.value;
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

const HTML_ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => HTML_ESCAPES[character] ?? character);
}

// System data collection

/** A value that JSON can hold. */
type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/** A label and value pair that the page shows as one table row. */
interface Row {
  label: string;
  /** The text that the page shows. */
  value: string;
  /** The key in the JSON output. The default comes from the label. */
  key?: string;
  /** The machine value for the JSON output, such as a byte count. The default is `value`. */
  raw?: JsonValue;
  /** The exact value with its unit. The page shows it when the pointer is on the value. */
  hint?: string;
  /** `true` if the host does not have the source of the value. `value` then gives the reason. */
  isAbsent?: boolean;
}

/** All system data that one request collects. */
interface SystemSnapshot {
  collectedAt: string;
  instance: Row[];
  os: Row[];
  uname: Row[];
  cpu: {
    model: string;
    count: number;
    speedMhz: number;
    cores: Row[];
  };
  memory: Row[];
  memoryTotal: number;
  filesystem: Row[];
  container: Row[];
  security: Row[];
  network: Row[];
  clock: Row[];
  process: Row[];
  runtime: Row[];
  versions: Row[];
  binaries: Row[];
  env: Row[];
}

/**
 * Collects the host, process, and environment data for the current request.
 * The environment values are not redacted, but `hidePassword` removed the password of the page at the start.
 *
 * @param requestNumber The position of the current request in the requests of this instance. The first request has the number 1.
 * @returns The system snapshot.
 *
 * @example
 * const snapshot = await collectSystemSnapshot(1);
 * console.log(snapshot.cpu.model);
 */
async function collectSystemSnapshot(requestNumber: number): Promise<SystemSnapshot> {
  const cpus = os.cpus();
  const [osRows, filesystem, container, security, runtime, binaries] = await Promise.all([getOs(), getFilesystem(), getContainer(), getSecurity(), getRuntime(), getBinaries()]);

  return {
    collectedAt: new Date().toISOString(),
    instance: getInstance(requestNumber),
    os: osRows,
    uname: getUname(),
    cpu: {
      model: cpus[0]?.model ?? "unknown",
      count: os.availableParallelism(),
      speedMhz: cpus[0]?.speed ?? 0,
      cores: cpus.map((cpu, index) => ({
        label: `cpu${index}`,
        value: `${cpu.model} at ${cpu.speed} MHz`,
      })),
    },
    memory: getMemory(),
    memoryTotal: os.totalmem(),
    filesystem,
    container,
    security,
    network: getNetwork(),
    clock: getClock(),
    process: getProcess(),
    runtime,
    versions: toRows(process.versions),
    binaries,
    env: toRows(process.env),
  };
}

/**
 * Formats a byte count with a binary unit.
 *
 * @param bytes The byte count.
 * @returns The formatted value, such as `1.50 GiB`.
 *
 * @example
 * formatBytes(1536); // "1.50 KiB"
 */
function formatBytes(bytes: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const exponent = Math.min(Math.floor(Math.log2(Math.max(bytes, 1)) / 10), units.length - 1);

  if (exponent === 0) {
    return `${bytes} B`;
  }

  return `${(bytes / 1024 ** exponent).toFixed(2)} ${units[exponent]}`;
}

/**
 * Builds a row for a byte count. The page shows a binary unit, and the JSON output gets the exact count.
 *
 * @param label The label of the row.
 * @param bytes The byte count.
 * @returns The row.
 *
 * @example
 * bytesRow("Total", 17179869184); // { label: "Total", value: "16.00 GiB", raw: 17179869184, hint: "17,179,869,184 bytes" }
 */
function bytesRow(label: string, bytes: number): Row {
  return { label, value: formatBytes(bytes), raw: bytes, hint: `${formatCount(bytes)} bytes` };
}

/**
 * Builds a row for a duration. The page shows days, hours, minutes, and seconds, and the JSON output gets the seconds.
 *
 * @param label The label of the row.
 * @param seconds The duration in seconds.
 * @returns The row.
 *
 * @example
 * durationRow("Uptime", 3725.4); // { label: "Uptime", value: "0d 1h 2m 5s", raw: 3725.4, hint: "3,725.4 seconds" }
 */
function durationRow(label: string, seconds: number): Row {
  return { label, value: formatDuration(seconds), raw: seconds, hint: `${formatCount(seconds)} seconds` };
}

/**
 * Builds a row for a value that the host cannot give. The JSON output gets `null`.
 *
 * @param label The label of the row.
 * @param reason The reason, which the page shows after "Not available: ".
 * @returns The row.
 *
 * @example
 * absentRow("Seccomp mode", "/proc/self/status exists only on Linux");
 */
function absentRow(label: string, reason: string): Row {
  return { label, value: `Not available: ${reason}`, isAbsent: true };
}

/**
 * Formats a number with a comma between each group of 3 digits, so that a person can read a large count.
 *
 * @param count The number.
 * @returns The formatted number, with 3 decimal places at most.
 *
 * @example
 * formatCount(17179869184); // "17,179,869,184"
 */
function formatCount(count: number): string {
  return count.toLocaleString("en-US", { maximumFractionDigits: 3 });
}

/**
 * Reads a system file, such as a file in `/proc` or `/sys`. These files exist only on Linux.
 *
 * @param path The absolute path of the file.
 * @returns The content with no space at the ends, or `null` if the host does not have the file or the process cannot read it.
 *
 * @example
 * const status = await readSystemFile("/proc/self/status");
 */
async function readSystemFile(path: string): Promise<string | null> {
  try {
    return (await readFile(`${SYSTEM_ROOT}${path}`, "utf8")).trim();
  } catch {
    return null;
  }
}

/**
 * Examines if a system path exists. The function does not read the path, so it also works for a device file.
 *
 * @param path The absolute path.
 * @returns `true` if the path exists.
 *
 * @example
 * const isInDocker = await hasSystemPath("/.dockerenv");
 */
async function hasSystemPath(path: string): Promise<boolean> {
  try {
    await access(`${SYSTEM_ROOT}${path}`);

    return true;
  } catch {
    return false;
  }
}

/**
 * Returns the first of some system files that the process can read.
 *
 * @param paths The absolute paths, in the order of preference.
 * @returns The path and the content of the first file, or `undefined` if the process can read none of them.
 *
 * @example
 * const cpuMax = await readFirstSystemFile(["/sys/fs/cgroup/app/cpu.max", "/sys/fs/cgroup/cpu.max"]);
 */
async function readFirstSystemFile(paths: string[]): Promise<{ path: string; content: string } | undefined> {
  const contents = await Promise.all(paths.map(readSystemFile));
  const index = contents.findIndex((content) => content !== null);
  const path = paths[index];
  const content = contents[index];

  if (path === undefined || content === null || content === undefined) {
    return undefined;
  }

  return { path, content };
}

function toRows(record: Record<string, string | undefined>): Row[] {
  return Object.entries(record)
    .map(([label, value]) => ({ label, value: value ?? "" }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/**
 * Collects the identity and the lifecycle of this instance, so that instance reuse and scale-out show.
 * A platform that starts a second instance gives a different instance ID and a lower request count.
 *
 * @param requestNumber The position of the current request in the requests of this instance.
 * @returns The rows of the Instance section.
 *
 * @example
 * getInstance(1); // The "Start type" row says that the request is a cold start.
 */
function getInstance(requestNumber: number): Row[] {
  const isColdStart = requestNumber === 1;
  const startType = isColdStart ? "Cold: this request is the first request of the instance" : `Warm: this request is request ${formatCount(requestNumber)} of the instance`;
  const firstRequestMs = Math.round(instance.firstRequestAt - instance.startedAt);
  const listenMs = Math.round(instance.listeningAt - instance.startedAt);

  return [
    { label: "Instance ID", value: instance.id },
    { label: "Start type", value: startType, raw: isColdStart ? "cold" : "warm" },
    { label: "Request count", value: formatCount(requestNumber), raw: requestNumber, hint: "All routes and all clients, since the process start" },
    { label: "Started at", value: new Date(instance.startedAt).toISOString() },
    durationRow("Uptime", process.uptime()),
    { label: "Start duration", value: `${formatCount(listenMs)} ms from the process start to the open port`, raw: listenMs },
    { label: "First request", value: `${formatCount(firstRequestMs)} ms after the process start`, raw: firstRequestMs },
    { label: "Hostname", value: os.hostname() },
  ];
}

async function getOs(): Promise<Row[]> {
  const osRelease = await readSystemFile("/etc/os-release");
  const releaseRows = osRelease ? parseOsRelease(osRelease) : await getMacOsRelease();
  const libc = getLibc(process.report.getReport());

  const rows: Row[] = [
    { label: "Platform", value: os.platform() },
    ...releaseRows,
    { label: "Kernel", value: `${os.type()} ${os.release()}` },
    { label: "Kernel build", value: os.version() },
  ];

  if (libc) {
    rows.push({ label: "glibc runtime", value: libc });
  }

  return rows;
}

function parseOsRelease(content: string): Row[] {
  return content
    .split("\n")
    .filter((line) => line.includes("=") && !line.startsWith("#"))
    .map((line) => {
      const [key, ...rest] = line.split("=");

      return { label: key ?? "", key: key ?? "", value: rest.join("=").replace(/^"|"$/g, "") };
    });
}

async function getMacOsRelease(): Promise<Row[]> {
  const plist = await readSystemFile("/System/Library/CoreServices/SystemVersion.plist");

  if (!plist) {
    return [];
  }

  const pairs = [...plist.matchAll(/<key>(\w+)<\/key>\s*<string>([^<]*)<\/string>/g)];

  return pairs.map((match) => ({ label: match[1] ?? "", key: match[1] ?? "", value: match[2] ?? "" }));
}

function getLibc(report: object): string | undefined {
  const header = "header" in report ? report.header : undefined;
  const hasLibc = typeof header === "object" && header !== null && "glibcVersionRuntime" in header;

  if (!hasLibc || typeof header.glibcVersionRuntime !== "string") {
    return undefined;
  }

  return header.glibcVersionRuntime;
}

function getUname(): Row[] {
  return [
    { label: "Kernel name", value: os.type() },
    { label: "Hostname", value: os.hostname() },
    { label: "Kernel release", value: os.release() },
    { label: "Kernel version", value: os.version() },
    { label: "Machine", value: os.machine() },
    { label: "Platform", value: os.platform() },
    { label: "Architecture", value: os.arch() },
    { label: "Endianness", value: os.endianness() },
    durationRow("Uptime", os.uptime()),
    { label: "Load average (1, 5, 15 min)", key: "loadAverage", value: os.loadavg().map((load) => load.toFixed(2)).join(", "), raw: os.loadavg() },
    { label: "Home directory", value: os.homedir() },
    { label: "Temp directory", value: os.tmpdir() },
  ];
}

function getMemory(): Row[] {
  const total = os.totalmem();
  const free = os.freemem();
  const usage = process.memoryUsage();
  const used = total - free;
  const limit = process.constrainedMemory();

  // Without a cgroup limit, constrainedMemory() returns 0 or a value near 2^64, so only a value below the host total is a real limit.
  const hasLimit = limit > 0 && limit < total;

  return [
    bytesRow("Total", total),
    bytesRow("Free", free),
    { label: "Used", value: `${formatBytes(used)} (${((used / total) * 100).toFixed(1)}%)`, raw: used, hint: `${formatCount(used)} bytes` },
    hasLimit ? bytesRow("Memory limit", limit) : { label: "Memory limit", value: "No limit: the process can use the total of the host", raw: null },
    bytesRow("Available memory", process.availableMemory()),
    bytesRow("Process RSS", usage.rss),
    bytesRow("Process heap used", usage.heapUsed),
    bytesRow("Process heap total", usage.heapTotal),
    bytesRow("Process external", usage.external),
    bytesRow("Process array buffers", usage.arrayBuffers),
  ];
}

// The names of the filesystem types that `statfs` returns as a number.
const FILESYSTEM_TYPES: ReadonlyMap<number, string> = new Map([
  [0x1a, "apfs"],
  [0x6969, "nfs"],
  [0x9fa0, "proc"],
  [0xef53, "ext4"],
  [0x01021994, "tmpfs"],
  [0x2fc12fc1, "zfs"],
  [0x58465342, "xfs"],
  [0x65735546, "fuse"],
  [0x73717368, "squashfs"],
  [0x794c7630, "overlayfs"],
  [0x9123683e, "btrfs"],
]);

/**
 * Collects the filesystem data: the mount mode of the root, and for each path the result of a test write and the free space.
 *
 * @returns The rows of the Filesystem section.
 *
 * @example
 * const rows = await getFilesystem();
 */
async function getFilesystem(): Promise<Row[]> {
  const paths = [...new Set(["/", "/tmp", os.tmpdir(), process.cwd(), os.homedir()])];
  const [rootMount, ...pathRows] = await Promise.all([getRootMount(), ...paths.map(examinePath)]);

  return [rootMount, ...pathRows];
}

/**
 * Reads the mount mode of the root filesystem from `/proc/mounts`.
 * A test write is not sufficient for this fact, because a write to `/` also fails when the user is not root.
 *
 * @returns The "Root mount" row.
 *
 * @example
 * const row = await getRootMount(); // { label: "Root mount", value: "Read-only (overlay)", raw: "ro" }
 */
async function getRootMount(): Promise<Row> {
  const label = "Root mount";
  const mounts = await readSystemFile("/proc/mounts");

  if (mounts === null) {
    return { ...absentRow(label, "/proc/mounts exists only on Linux"), key: "rootMount" };
  }

  // Each line has the device, the mount point, the type, and the options. The last line for "/" is the mount in use.
  const [, , type = "", options = ""] = mounts.split("\n").map((line) => line.split(" ")).findLast((fields) => fields[1] === "/") ?? [];
  const isReadOnly = options.split(",").includes("ro");

  return { label, key: "rootMount", value: `${isReadOnly ? "Read-only" : "Read-write"} (${type})`, raw: isReadOnly ? "ro" : "rw" };
}

/**
 * Examines one path: writes a small file and deletes it, and reads the free space.
 *
 * @param path The directory to examine.
 * @returns The row of the path.
 *
 * @example
 * const row = await examinePath("/tmp"); // value: "Writable. 12.30 GiB free of 64.00 GiB (tmpfs)"
 */
async function examinePath(path: string): Promise<Row> {
  const [writeError, space] = await Promise.all([testWrite(path), readSpace(path)]);
  const writeText = writeError ? `Not writable (${writeError})` : "Writable";
  const spaceText = space ? `${formatBytes(space.freeBytes)} free of ${formatBytes(space.totalBytes)} (${space.type})` : "Cannot read the free space";

  return {
    label: path,
    value: `${writeText}. ${spaceText}`,
    raw: { isWritable: writeError === undefined, writeError: writeError ?? null, freeBytes: space?.freeBytes ?? null, totalBytes: space?.totalBytes ?? null, type: space?.type ?? null },
    hint: "A test write of 7 bytes, which the server deletes, gives the write result",
  };
}

/**
 * Writes a small file in a directory and deletes it. The name is random, so that 2 requests at the same time do not use the same file.
 *
 * @param directory The directory.
 * @returns The error code if the write failed, such as `EROFS` or `EACCES`, or `undefined` if the write passed.
 *
 * @example
 * const error = await testWrite("/tmp"); // undefined
 */
async function testWrite(directory: string): Promise<string | undefined> {
  const file = join(directory, `.sysdump-write-test-${randomBytes(6).toString("hex")}`);

  try {
    // The "wx" flag fails if the file exists, so the test cannot replace a file of the host.
    await writeFile(file, "sysdump", { flag: "wx" });
    await rm(file);

    return undefined;
  } catch (error) {
    return error instanceof Error && "code" in error ? String(error.code) : "unknown error";
  }
}

/**
 * Reads the free space and the type of the filesystem that holds a path.
 *
 * @param path The path.
 * @returns The space that a user with no special rights can use, the total space, and the type, or `undefined` if the call failed.
 *
 * @example
 * const space = await readSpace("/tmp"); // { freeBytes: 13207024435, totalBytes: 68719476736, type: "tmpfs" }
 */
async function readSpace(path: string): Promise<{ freeBytes: number; totalBytes: number; type: string } | undefined> {
  try {
    const stats = await statfs(path);
    const type = FILESYSTEM_TYPES.get(stats.type) ?? `type 0x${stats.type.toString(16)}`;

    return { freeBytes: stats.bavail * stats.bsize, totalBytes: stats.blocks * stats.bsize, type };
  } catch {
    return undefined;
  }
}

const CGROUP_ROOT = "/sys/fs/cgroup";

// A cgroup v1 file with no limit holds a number near 2^63, so a larger value than this number is not a real limit.
const MAX_REAL_LIMIT_BYTES = 2 ** 60;

/**
 * Collects the container data: the container marker, the cgroup limits, and the hypervisor hint.
 *
 * @returns The rows of the Container section.
 *
 * @example
 * const rows = await getContainer();
 */
async function getContainer(): Promise<Row[]> {
  const [runtime, cgroupRows, hypervisor, init, commandLine] = await Promise.all([
    getContainerRuntime(),
    getCgroupRows(),
    getHypervisor(),
    readSystemFile("/proc/1/comm"),
    readSystemFile("/proc/cmdline"),
  ]);

  return [
    runtime,
    ...cgroupRows,
    hypervisor,
    init === null ? absentRow("PID 1", "/proc/1/comm exists only on Linux") : { label: "PID 1", key: "pid1", value: init },
    commandLine === null ? absentRow("Kernel command line", "/proc/cmdline exists only on Linux") : { label: "Kernel command line", value: commandLine },
  ];
}

/**
 * Finds the container runtime from its marker file or its environment variable.
 *
 * @returns The "Container runtime" row.
 *
 * @example
 * const row = await getContainerRuntime(); // { label: "Container runtime", value: "Docker (/.dockerenv exists)", raw: "docker" }
 */
async function getContainerRuntime(): Promise<Row> {
  const label = "Container runtime";
  const [hasDockerFile, hasPodmanFile] = await Promise.all([hasSystemPath("/.dockerenv"), hasSystemPath("/run/.containerenv")]);

  if (hasDockerFile) {
    return { label, value: "Docker (/.dockerenv exists)", raw: "docker" };
  }

  if (hasPodmanFile) {
    return { label, value: "Podman (/run/.containerenv exists)", raw: "podman" };
  }

  if (process.env.KUBERNETES_SERVICE_HOST) {
    return { label, value: "Kubernetes (KUBERNETES_SERVICE_HOST is set)", raw: "kubernetes" };
  }

  return { label, value: "Not found: no container marker file and no Kubernetes variable", raw: null };
}

/**
 * Collects the cgroup version and the limits of the cgroup of this process.
 *
 * @returns The cgroup rows. On a host with no cgroup, each row says that the source is not available.
 *
 * @example
 * const rows = await getCgroupRows(); // The "CPU quota" row has the raw value 0.5 for "50000 100000" in cpu.max.
 */
async function getCgroupRows(): Promise<Row[]> {
  const membership = await readSystemFile("/proc/self/cgroup");

  if (membership === null) {
    const reason = "/proc/self/cgroup exists only on Linux";

    return ["cgroup version", "cgroup path", "CPU quota", "Memory limit", "Memory in use", "Swap limit", "Process limit"].map((label) => absentRow(label, reason));
  }

  // cgroup v2 has one line that starts with "0::". cgroup v1 has one line for each controller.
  const unifiedPath = membership.split("\n").find((line) => line.startsWith("0::"))?.slice(3);
  const isV2 = unifiedPath !== undefined && (await hasSystemPath(`${CGROUP_ROOT}/cgroup.controllers`));

  // Without a cgroup namespace, the files of the process are in the directory of its cgroup path, so that directory comes first.
  const directories = isV2 ? [`${CGROUP_ROOT}${unifiedPath === "/" ? "" : unifiedPath}`, CGROUP_ROOT] : [CGROUP_ROOT];
  const pathsOf = (file: string) => [...new Set(directories.map((directory) => `${directory}/${file}`))];

  const [cpu, memory, usage, swap, pids] = await Promise.all(
    isV2
      ? [pathsOf("cpu.max"), pathsOf("memory.max"), pathsOf("memory.current"), pathsOf("memory.swap.max"), pathsOf("pids.max")].map(readFirstSystemFile)
      : [[], pathsOf("memory/memory.limit_in_bytes"), pathsOf("memory/memory.usage_in_bytes"), pathsOf("memory/memory.memsw.limit_in_bytes"), pathsOf("pids/pids.max")].map(readFirstSystemFile),
  );

  return [
    { label: "cgroup version", value: isV2 ? "2" : "1", raw: isV2 ? 2 : 1 },
    { label: "cgroup path", value: isV2 ? (unifiedPath ?? "") : membership.replaceAll("\n", "; ") },
    isV2 ? cpuQuotaRow(cpu?.content.split(" ")) : cpuQuotaRow(await readV1CpuQuota()),
    cgroupBytesRow("Memory limit", memory?.content),
    cgroupBytesRow("Memory in use", usage?.content),
    cgroupBytesRow("Swap limit", swap?.content),
    cgroupCountRow("Process limit", pids?.content),
  ];
}

/**
 * Reads the CPU quota and the period of cgroup v1.
 *
 * @returns The quota and the period in microseconds as text, or `undefined` if the process cannot read the files.
 *
 * @example
 * const quota = await readV1CpuQuota(); // ["50000", "100000"]
 */
async function readV1CpuQuota(): Promise<string[] | undefined> {
  const [quota, period] = await Promise.all([readSystemFile(`${CGROUP_ROOT}/cpu/cpu.cfs_quota_us`), readSystemFile(`${CGROUP_ROOT}/cpu/cpu.cfs_period_us`)]);

  if (quota === null || period === null) {
    return undefined;
  }

  return [quota, period];
}

/**
 * Builds the "CPU quota" row from the quota and the period of the cgroup.
 *
 * @param fields The quota and the period in microseconds. The quota is `max` (cgroup v2) or `-1` (cgroup v1) when no limit applies.
 * @returns The row. The raw value is the count of CPUs that the process can use, or `null` for no limit.
 *
 * @example
 * cpuQuotaRow(["50000", "100000"]); // value: "0.50 CPU (50,000 of each 100,000 microseconds)", raw: 0.5
 */
function cpuQuotaRow(fields: string[] | undefined): Row {
  const label = "CPU quota";

  if (!fields) {
    return absentRow(label, "the cgroup of this process has no CPU quota file");
  }

  const [quota = "", period = ""] = fields;
  const hasNoLimit = quota === "max" || Number(quota) <= 0;

  if (hasNoLimit) {
    return { label, value: "No limit", raw: null };
  }

  const cpus = Number(quota) / Number(period);

  return { label, value: `${cpus.toFixed(2)} CPU (${formatCount(Number(quota))} of each ${formatCount(Number(period))} microseconds)`, raw: cpus };
}

/**
 * Builds a row for a cgroup file that holds a byte count or `max`.
 *
 * @param label The label of the row.
 * @param content The content of the file, or `undefined` if the process cannot read the file.
 * @returns The row. The raw value is the byte count, or `null` for no limit.
 *
 * @example
 * cgroupBytesRow("Memory limit", "268435456"); // value: "256.00 MiB", raw: 268435456
 */
function cgroupBytesRow(label: string, content: string | undefined): Row {
  if (content === undefined) {
    return absentRow(label, "the cgroup of this process has no file for this value");
  }

  const hasNoLimit = content === "max" || Number(content) > MAX_REAL_LIMIT_BYTES;

  if (hasNoLimit) {
    return { label, value: "No limit", raw: null };
  }

  return bytesRow(label, Number(content));
}

/**
 * Builds a row for a cgroup file that holds a count or `max`.
 *
 * @param label The label of the row.
 * @param content The content of the file, or `undefined` if the process cannot read the file.
 * @returns The row. The raw value is the count, or `null` for no limit.
 *
 * @example
 * cgroupCountRow("Process limit", "1024"); // value: "1,024", raw: 1024
 */
function cgroupCountRow(label: string, content: string | undefined): Row {
  if (content === undefined) {
    return absentRow(label, "the cgroup of this process has no file for this value");
  }

  if (content === "max") {
    return { label, value: "No limit", raw: null };
  }

  return { label, value: formatCount(Number(content)), raw: Number(content) };
}

// gVisor reports this fixed build text in /proc/version for each sandbox.
const GVISOR_VERSION_TEXT = "Sun Jan 10 15:06:54 PST 2016";

/**
 * Finds a hint of the hypervisor or the sandbox that runs the host. The result is a hint, because a platform can hide each marker.
 *
 * @returns The "Hypervisor hint" row.
 *
 * @example
 * const row = await getHypervisor(); // value: "Firecracker or a different microVM (the kernel command line has virtio_mmio devices)"
 */
async function getHypervisor(): Promise<Row> {
  const label = "Hypervisor hint";
  const [version, commandLine, vendor, product, xenType, cpuInfo] = await Promise.all(
    ["/proc/version", "/proc/cmdline", "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/product_name", "/sys/hypervisor/type", "/proc/cpuinfo"].map(readSystemFile),
  );

  if (version === null) {
    return absentRow(label, "/proc/version exists only on Linux");
  }

  if (version.includes(GVISOR_VERSION_TEXT)) {
    return { label, value: "gVisor (/proc/version has the fixed build text of gVisor)", raw: "gvisor" };
  }

  if (commandLine?.includes("virtio_mmio.device=")) {
    return { label, value: "Firecracker or a different microVM (the kernel command line has virtio_mmio devices)", raw: "firecracker" };
  }

  if (vendor !== null || product !== null) {
    const name = [vendor, product].filter(Boolean).join(" ");

    return { label, value: `${name} (from /sys/class/dmi/id)`, raw: name };
  }

  if (xenType !== null) {
    return { label, value: `${xenType} (from /sys/hypervisor/type)`, raw: xenType };
  }

  // The x86 kernel sets this CPU flag in a virtual machine. An ARM kernel has no such flag.
  const hasHypervisorFlag = cpuInfo !== null && /^flags\s*:.*\bhypervisor\b/m.test(cpuInfo);

  if (hasHypervisorFlag) {
    return { label, value: "A virtual machine of an unknown type (the CPU has the hypervisor flag)", raw: "unknown" };
  }

  return { label, value: "Not found: /proc and /sys have no hypervisor marker", raw: null };
}

// The Linux capabilities, in the order of their bit numbers.
const CAPABILITIES = [
  "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "LINUX_IMMUTABLE",
  "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE",
  "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE",
  "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
  "CHECKPOINT_RESTORE",
];

const SECCOMP_MODES: ReadonlyMap<string, string> = new Map([
  ["0", "Off"],
  ["1", "Strict"],
  ["2", "Filter"],
]);

/**
 * Collects the security context of the process: the user, seccomp, and the capabilities.
 *
 * @returns The rows of the Security section.
 *
 * @example
 * const rows = await getSecurity();
 */
async function getSecurity(): Promise<Row[]> {
  const [status, lsmLabel] = await Promise.all([readSystemFile("/proc/self/status"), readSystemFile("/proc/self/attr/current")]);
  const fields = new Map(status?.split("\n").map((line): [string, string] => [line.split(":")[0] ?? "", line.slice(line.indexOf(":") + 1).trim()]));
  const reason = "/proc/self/status exists only on Linux";
  const seccomp = fields.get("Seccomp");
  const noNewPrivileges = fields.get("NoNewPrivs");

  // getuid and the other functions do not exist on Windows.
  const userId = process.getuid?.();
  const groupId = process.getgid?.();
  const groups = process.getgroups?.();

  return [
    userId === undefined ? absentRow("User ID", "this platform has no user ID") : { label: "User ID", value: `${userId}${userId === 0 ? " (root)" : ""}`, raw: userId },
    groupId === undefined ? absentRow("Group ID", "this platform has no group ID") : { label: "Group ID", value: String(groupId), raw: groupId },
    groups === undefined ? absentRow("Supplementary groups", "this platform has no group IDs") : { label: "Supplementary groups", value: groups.join(", ") || "None", raw: groups },
    seccomp === undefined ? absentRow("Seccomp mode", reason) : { label: "Seccomp mode", value: `${SECCOMP_MODES.get(seccomp) ?? "Unknown"} (mode ${seccomp})`, raw: Number(seccomp) },
    noNewPrivileges === undefined ? absentRow("No new privileges", reason) : { label: "No new privileges", value: noNewPrivileges === "1" ? "On" : "Off", raw: noNewPrivileges === "1" },
    capabilityRow("Effective capabilities", fields.get("CapEff"), reason),
    capabilityRow("Permitted capabilities", fields.get("CapPrm"), reason),
    capabilityRow("Bounding capabilities", fields.get("CapBnd"), reason),
    lsmLabel === null ? absentRow("Security module label", "/proc/self/attr/current exists only on Linux") : { label: "Security module label", value: lsmLabel.replaceAll("\0", "") },
  ];
}

/**
 * Builds a row for a capability set. The kernel gives the set as a hexadecimal bit mask.
 *
 * @param label The label of the row.
 * @param mask The bit mask from `/proc/self/status`, or `undefined` if the host does not have the file.
 * @param reason The reason that the page shows when the mask is absent.
 * @returns The row. The raw value is the list of the capability names.
 *
 * @example
 * capabilityRow("Effective capabilities", "0000000000000401", "..."); // value: "2: CHOWN, NET_BIND_SERVICE", raw: ["CHOWN", "NET_BIND_SERVICE"]
 */
function capabilityRow(label: string, mask: string | undefined, reason: string): Row {
  if (mask === undefined) {
    return absentRow(label, reason);
  }

  const bits = BigInt(`0x${mask}`);
  const names = CAPABILITIES.filter((_name, index) => (bits >> BigInt(index)) & 1n);
  const hint = `Bit mask 0x${mask}`;

  if (names.length === 0) {
    return { label, value: "None", raw: names, hint };
  }

  return { label, value: `${names.length}: ${names.join(", ")}`, raw: names, hint };
}

function getNetwork(): Row[] {
  return Object.entries(os.networkInterfaces()).flatMap(([name, addresses]) =>
    (addresses ?? []).map((address) => ({
      label: name,
      value: `${address.family} ${address.cidr ?? address.address} mac ${address.mac}${address.internal ? " internal" : ""}`,
    })),
  );
}

/**
 * Collects the clock data of the host. The clock skew needs a request to a different host, so a probe measures it on demand.
 *
 * @returns The rows of the Clock section.
 *
 * @example
 * const rows = getClock(); // The "UTC offset" row has the raw value 60 for "+01:00".
 */
function getClock(): Row[] {
  const now = new Date();
  const offsetMinutes = -now.getTimezoneOffset();
  const sign = offsetMinutes < 0 ? "-" : "+";
  const hours = String(Math.floor(Math.abs(offsetMinutes) / 60)).padStart(2, "0");
  const minutes = String(Math.abs(offsetMinutes) % 60).padStart(2, "0");
  const variable = process.env.TZ;

  return [
    { label: "Time zone", value: Intl.DateTimeFormat().resolvedOptions().timeZone },
    { label: "UTC offset", value: `${sign}${hours}:${minutes}`, raw: offsetMinutes, hint: `${offsetMinutes} minutes` },
    { label: "UTC time", value: now.toISOString() },
    { label: "Local time", value: now.toString() },
    variable === undefined ? { label: "TZ variable", key: "tzVariable", value: "Not set: the host default applies", raw: null } : { label: "TZ variable", key: "tzVariable", value: variable },
  ];
}

function getProcess(): Row[] {
  const user = os.userInfo();
  const resources = process.resourceUsage();

  return [
    { label: "PID", value: String(process.pid), raw: process.pid },
    { label: "Parent PID", value: String(process.ppid), raw: process.ppid },
    { label: "User", value: `${user.username} (uid ${user.uid}, gid ${user.gid})` },
    { label: "Shell", value: user.shell ?? "none" },
    { label: "Working directory", value: process.cwd() },
    { label: "Executable", value: process.execPath },
    { label: "Arguments", value: process.argv.join(" "), raw: process.argv },
    durationRow("Process uptime", process.uptime()),
    { label: "Process title", value: process.title },
    { label: "User CPU time", value: `${(resources.userCPUTime / 1000).toFixed(1)} ms`, raw: resources.userCPUTime / 1000 },
    { label: "System CPU time", value: `${(resources.systemCPUTime / 1000).toFixed(1)} ms`, raw: resources.systemCPUTime / 1000 },
    bytesRow("Max RSS", resources.maxRSS * 1024),
    { label: "Voluntary context switches", value: formatCount(resources.voluntaryContextSwitches), raw: resources.voluntaryContextSwitches },
    { label: "Involuntary context switches", value: formatCount(resources.involuntaryContextSwitches), raw: resources.involuntaryContextSwitches },
  ];
}

// The device files and the driver file that show a GPU on Linux.
const GPU_PATHS = ["/dev/nvidia0", "/dev/nvidiactl", "/proc/driver/nvidia/version", "/dev/dri/renderD128", "/dev/kfd"];

/**
 * Collects the runtime data of Node.js: the flags, the features, the heap limit, and the GPU.
 *
 * @returns The rows of the Runtime section.
 *
 * @example
 * const rows = await getRuntime();
 */
async function getRuntime(): Promise<Row[]> {
  const features = Object.entries(process.features).filter(([, value]) => Boolean(value)).map(([name, value]) => (value === true ? name : `${name}=${String(value)}`));
  const nodeOptions = process.env.NODE_OPTIONS;
  const threadPoolSize = process.env.UV_THREADPOOL_SIZE;

  return [
    { label: "Node.js version", value: process.version },
    { label: "Release line", value: process.release.lts ? `LTS ${process.release.lts}` : "Not an LTS release", raw: process.release.lts ?? null },
    { label: "Exec arguments", value: process.execArgv.join(" ") || "None", raw: process.execArgv },
    nodeOptions ? { label: "NODE_OPTIONS", key: "nodeOptions", value: nodeOptions } : { label: "NODE_OPTIONS", key: "nodeOptions", value: "Not set", raw: null },
    { label: "Features", value: features.join(", "), raw: features },
    bytesRow("V8 heap limit", getHeapStatistics().heap_size_limit),
    { label: "Thread pool size", value: threadPoolSize ?? "4 (the default, UV_THREADPOOL_SIZE is not set)", raw: Number(threadPoolSize ?? 4) },
    { label: "Available parallelism", value: String(os.availableParallelism()), raw: os.availableParallelism() },
    await getGpu(),
  ];
}

/**
 * Examines if the host has a GPU. The check reads only the names of Linux device files and starts no process.
 *
 * @returns The "GPU" row. The raw value is the list of the paths that exist.
 *
 * @example
 * const row = await getGpu(); // value: "Found: /dev/nvidia0, /dev/nvidiactl"
 */
async function getGpu(): Promise<Row> {
  const label = "GPU";

  if (os.platform() !== "linux" && !SYSTEM_ROOT) {
    return absentRow(label, "the check reads Linux device files");
  }

  const exists = await Promise.all(GPU_PATHS.map(hasSystemPath));
  const found = GPU_PATHS.filter((_path, index) => exists[index]);

  if (found.length === 0) {
    return { label, value: "Not found: no NVIDIA, DRI, or AMD device file exists", raw: [] };
  }

  return { label, value: `Found: ${found.join(", ")}`, raw: found };
}

// The page shows which of these programs the PATH of the process has.
const BINARIES = ["sh", "bash", "git", "curl", "wget", "tar", "unzip", "openssl", "ssh", "python3", "python", "node", "npm", "pnpm", "yarn", "bun", "deno", "go", "ruby", "java", "gcc", "make", "docker", "ffmpeg", "nvidia-smi"];

/**
 * Finds each program of `BINARIES` in the PATH directories. The function starts no process.
 *
 * @returns One row for each program, with its path or the text that the PATH does not have it.
 *
 * @example
 * const rows = await getBinaries(); // { label: "git", value: "/usr/bin/git" }
 */
async function getBinaries(): Promise<Row[]> {
  const directories = (process.env.PATH ?? "").split(delimiter).filter(Boolean);

  return Promise.all(
    BINARIES.map(async (name) => {
      const candidates = directories.map((directory) => join(directory, name));
      const isExecutable = await Promise.all(candidates.map(canExecute));
      const path = candidates.find((_candidate, index) => isExecutable[index]);

      return path ? { label: name, value: path } : { label: name, value: "Not found in PATH", raw: null };
    }),
  );
}

/**
 * Examines if the process can execute a file.
 *
 * @param path The path of the file.
 * @returns `true` if the file exists and the process has the execute permission.
 *
 * @example
 * await canExecute("/usr/bin/git"); // true
 */
async function canExecute(path: string): Promise<boolean> {
  try {
    await access(path, constants.X_OK);

    return true;
  } catch {
    return false;
  }
}

function formatDuration(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = Math.floor(seconds % 60);

  return `${days}d ${hours}h ${minutes}m ${rest}s`;
}
