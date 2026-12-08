import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { readFile, statfs } from "node:fs/promises";
import { createServer, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import os from "node:os";
import { text } from "node:stream/consumers";
import { parseArgs } from "node:util";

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

// Separates the keys of sysdump from other uses of the same password.
const KEY_SALT = "sysdump-v1";

// Increase this number when a key of the JSON output gets a new name or a new meaning.
const JSON_SCHEMA_VERSION = 1;

const SIGN_IN_PATH = "/login";
const SESSION_COOKIE = "sysdump_session";
const SESSION_SECONDS = 3600;
const MAX_SIGN_IN_BODY_BYTES = 4096;

// One process accepts this many sign-in attempts from all clients in each window.
const MAX_ATTEMPTS = 10;
const ATTEMPT_WINDOW_MS = 60_000;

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
}

/** Sends the response of one GET route. The server calls a route only for a client with a session. */
type Route = (context: RouteContext) => Promise<void> | void;

// Each GET route that shows data. The server sends status 404 for a path that is not in this table.
const ROUTES: ReadonlyMap<string, Route> = new Map<string, Route>([
  ["/", sendSnapshot],
  ["/json", sendJson],
]);

// Reads the password before the server takes requests, and removes it from the data that the page shows.
const credentials = loadCredentials();

// The count of the sign-in attempts in the current window.
const attempts = { count: 0, windowStart: 0 };

// Downloads the styles before the server takes requests. These constants must come first, because the top-level await runs at this line.
const assets = await loadAssets();

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? "/", "http://localhost");
  const path = url.pathname;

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
    await route({ request, response, url });
  } catch (error) {
    console.error(error);
    response.writeHead(500, { "content-type": "text/plain" }).end("Cannot collect the system data\n");
  }
});

server.listen(port, host, () => {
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
  const isNewWindow = now - attempts.windowStart >= ATTEMPT_WINDOW_MS;

  if (isNewWindow) {
    attempts.windowStart = now;
    attempts.count = 0;
  }

  attempts.count += 1;

  return attempts.count <= MAX_ATTEMPTS;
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
 * await sendSnapshot({ request, response, url });
 */
async function sendSnapshot(context: RouteContext): Promise<void> {
  const accept = context.request.headers.accept ?? "";
  const wantsJson = accept.includes("application/json") && !accept.includes("text/html");

  if (wantsJson) {
    await sendJson(context);
    return;
  }

  const snapshot = await collectSystemSnapshot();
  const html = renderPage(buildSections(context.request.headers, snapshot), snapshot);

  context.response.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html);
}

/**
 * Sends the snapshot as JSON, so that a script can compare 2 runtimes.
 *
 * @param context The request, the response, and the URL.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await sendJson({ request, response, url });
 */
async function sendJson({ request, response }: RouteContext): Promise<void> {
  const snapshot = await collectSystemSnapshot();
  const body = toJsonSnapshot(buildSections(request.headers, snapshot), snapshot);

  response.writeHead(200, { "content-type": "application/json; charset=utf-8" }).end(`${JSON.stringify(body, null, 2)}\n`);
}

/** The JSON form of the snapshot. Each section is an object, so that `jq` and `diff` can address one value by its key. */
interface JsonSnapshot {
  /** Changes when a key gets a new name or a new meaning. */
  schemaVersion: number;
  collectedAt: string;
  sections: Record<string, Record<string, JsonValue>>;
}

/**
 * Converts the sections to the JSON form. A row with no source gives `null`.
 *
 * @param sections The sections of the page.
 * @param snapshot The system data for this request.
 * @returns The JSON snapshot.
 *
 * @example
 * const body = toJsonSnapshot(buildSections(request.headers, snapshot), snapshot);
 * body.sections.memory.total; // 17179869184
 */
function toJsonSnapshot(sections: Section[], snapshot: SystemSnapshot): JsonSnapshot {
  const entries = sections.map((section) => {
    const keys = toJsonKeys(section);
    const values = section.rows.map((row, index): [string, JsonValue] => [keys[index] ?? row.label, toJsonValue(row)]);

    return [section.id, Object.fromEntries(values)];
  });

  return { schemaVersion: JSON_SCHEMA_VERSION, collectedAt: snapshot.collectedAt, sections: Object.fromEntries(entries) };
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

  return row.raw ?? row.value;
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

// Page rendering

/**
 * Builds the sections that the page and the JSON output show, in the order of the page.
 *
 * @param headers The request headers.
 * @param snapshot The system data for this request.
 * @returns The sections.
 *
 * @example
 * const sections = buildSections(request.headers, await collectSystemSnapshot());
 */
function buildSections(headers: IncomingHttpHeaders, snapshot: SystemSnapshot): Section[] {
  const headerRows: Row[] = Object.entries(headers)
    .map(([label, value]) => ({ label, value: hideSessionCookie(Array.isArray(value) ? value.join(", ") : (value ?? "")) }))
    .sort((a, b) => a.label.localeCompare(b.label));

  return [
    { id: "headers", title: "Headers", keyLabel: "Header", rows: headerRows, mono: true },
    { id: "env", title: "Environment", keyLabel: "Variable", rows: snapshot.env, mono: true },
    { id: "os", title: "OS", keyLabel: "Field", rows: snapshot.os, mono: false },
    { id: "kernel", title: "Kernel", keyLabel: "Field", rows: snapshot.uname, mono: false },
    { id: "cpu", title: "CPU", keyLabel: "CPU", rows: snapshot.cpu.cores, mono: true },
    { id: "memory", title: "Memory", keyLabel: "Measure", rows: snapshot.memory, mono: false },
    { id: "disk", title: "Disk", keyLabel: "Path", rows: snapshot.disk, mono: true },
    { id: "limits", title: "Limits", keyLabel: "Measure", rows: snapshot.limits, mono: false },
    { id: "network", title: "Network", keyLabel: "Interface", rows: snapshot.network, mono: true },
    { id: "process", title: "Process", keyLabel: "Field", rows: snapshot.process, mono: false },
    { id: "versions", title: "Versions", keyLabel: "Component", rows: snapshot.versions, mono: true },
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

/** The content of one system file. `content` is `null` when the file cannot be read. */
interface RawFile {
  path: string;
  content: string | null;
}

/** All system data that one request collects. */
interface SystemSnapshot {
  collectedAt: string;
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
  disk: Row[];
  limits: Row[];
  network: Row[];
  process: Row[];
  versions: Row[];
  env: Row[];
}

/**
 * Collects the host, process, and environment data for the current request.
 * The environment values are not redacted, but `hidePassword` removed the password of the page at the start.
 *
 * @returns The system snapshot.
 *
 * @example
 * const snapshot = await collectSystemSnapshot();
 * console.log(snapshot.cpu.model);
 */
async function collectSystemSnapshot(): Promise<SystemSnapshot> {
  const cpus = os.cpus();
  const files = await Promise.all(RAW_FILE_PATHS.map(readRawFile));

  return {
    collectedAt: new Date().toISOString(),
    os: await getOs(files),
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
    disk: await getDisk(),
    limits: getLimits(files),
    network: getNetwork(),
    process: getProcess(),
    versions: toRows(process.versions),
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

// The OS and limit sections read these files. The files exist only on Linux hosts.
const RAW_FILE_PATHS = ["/etc/os-release", "/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/memory.max"];

async function readRawFile(path: string): Promise<RawFile> {
  try {
    return { path, content: await readFile(path, "utf8") };
  } catch {
    return { path, content: null };
  }
}

function toRows(record: Record<string, string | undefined>): Row[] {
  return Object.entries(record)
    .map(([label, value]) => ({ label, value: value ?? "" }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

async function getOs(files: RawFile[]): Promise<Row[]> {
  const osRelease = files.find((file) => file.path === "/etc/os-release")?.content;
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

      return { label: key ?? "", value: rest.join("=").replace(/^"|"$/g, "") };
    });
}

async function getMacOsRelease(): Promise<Row[]> {
  const plist = await readRawFile("/System/Library/CoreServices/SystemVersion.plist");

  if (!plist.content) {
    return [];
  }

  const pairs = [...plist.content.matchAll(/<key>(\w+)<\/key>\s*<string>([^<]*)<\/string>/g)];

  return pairs.map((match) => ({ label: match[1] ?? "", value: match[2] ?? "" }));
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

async function getDisk(): Promise<Row[]> {
  const mounts = ["/", os.tmpdir(), process.cwd()];
  const stats = await Promise.all(mounts.map(readDiskStats));

  return stats.flat();
}

async function readDiskStats(path: string): Promise<Row[]> {
  try {
    const stats = await statfs(path);
    const total = stats.blocks * stats.bsize;
    const free = stats.bavail * stats.bsize;

    return [{ label: path, value: `${formatBytes(free)} free of ${formatBytes(total)}` }];
  } catch (error) {
    return [{ label: path, value: `Cannot read: ${String(error)}` }];
  }
}

function getLimits(files: RawFile[]): Row[] {
  const cgroupFiles = files.filter((file) => file.path.startsWith("/sys/fs/cgroup/"));
  const rows = cgroupFiles.map((file) => ({ label: file.path, value: file.content?.trim() ?? "Not available" }));
  const resources = process.resourceUsage();

  return [
    ...rows,
    { label: "User CPU time", value: `${(resources.userCPUTime / 1000).toFixed(1)} ms` },
    { label: "System CPU time", value: `${(resources.systemCPUTime / 1000).toFixed(1)} ms` },
    { label: "Max RSS", value: formatBytes(resources.maxRSS * 1024) },
    { label: "Voluntary context switches", value: String(resources.voluntaryContextSwitches) },
    { label: "Involuntary context switches", value: String(resources.involuntaryContextSwitches) },
  ];
}

function getNetwork(): Row[] {
  return Object.entries(os.networkInterfaces()).flatMap(([name, addresses]) =>
    (addresses ?? []).map((address) => ({
      label: name,
      value: `${address.family} ${address.cidr ?? address.address} mac ${address.mac}${address.internal ? " internal" : ""}`,
    })),
  );
}

function getProcess(): Row[] {
  const user = os.userInfo();

  return [
    { label: "PID", value: String(process.pid), raw: process.pid },
    { label: "Parent PID", value: String(process.ppid), raw: process.ppid },
    { label: "User", value: `${user.username} (uid ${user.uid}, gid ${user.gid})` },
    { label: "Shell", value: user.shell ?? "none" },
    { label: "Working directory", value: process.cwd() },
    { label: "Executable", value: process.execPath },
    { label: "Arguments", value: process.argv.join(" ") },
    { label: "Exec arguments", value: process.execArgv.join(" ") || "none" },
    durationRow("Process uptime", process.uptime()),
    { label: "Process title", value: process.title },
    { label: "Time zone", value: Intl.DateTimeFormat().resolvedOptions().timeZone },
  ];
}

function formatDuration(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = Math.floor(seconds % 60);

  return `${days}d ${hours}h ${minutes}m ${rest}s`;
}
