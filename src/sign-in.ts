// The password protection: the password, the session cookie, the transport check, and the sign-in page.

import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { parseArgs } from "node:util";

import { ALLOWS_HTTP, ATTEMPT_WINDOW_MS, MAX_ATTEMPTS, MAX_SIGN_IN_BODY_BYTES, MIN_PASSWORD_LENGTH, PASSWORD_ENV, REDACTED, SESSION_SECONDS, SIGN_IN_PATH } from "./config.ts";
import { escapeHtml } from "./text.ts";
import { takeSlot, type WindowCounter } from "./rate-limit.ts";
import { sendText } from "./respond.ts";

/** The keys that the server derives from the password. The server does not keep the password. */
interface Credentials {
  /** The server compares this key with the key of each sign-in attempt. */
  verifier: Buffer;
  /** Signs the session cookie. A new password gives a new key, so the old sessions stop. */
  sessionKey: Buffer;
}

/** The styles of the sign-in page. The page holds them inline, because each file of the server needs a session. */
export interface SignInStyles {
  /** The HTML for the `<head>` element. */
  head: string;
  /** The `Content-Security-Policy` header value, which permits only these styles. */
  csp: string;
}

/** The options of `signIn`. */
interface SignInOptions {
  credentials: Credentials;
  styles: SignInStyles;
}

/** The options of `sendSignInPage`. */
interface SendSignInPageOptions {
  status: number;
  /** The error message, if the last attempt failed. */
  message?: string;
}

// Separates the keys of sysdump from other uses of the same password.
const KEY_SALT = "sysdump-v1";

const SESSION_COOKIE = "sysdump_session";

const INCORRECT_MESSAGE = "The password is incorrect.";
const LOCKED_MESSAGE = "Too many attempts. Try again in 1 minute.";

const LOCAL_HOSTNAMES: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

// The count of the sign-in attempts in the current window.
const attempts: WindowCounter = { count: 0, windowStart: 0 };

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
export function loadCredentials(): Credentials {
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
export function hasSafeTransport(request: IncomingMessage): boolean {
  if (ALLOWS_HTTP) {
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
 * Examines the session cookie of a request.
 *
 * @param request The request.
 * @param credentials The keys of the server.
 * @returns `true` if the cookie has a correct signature and the session has not expired.
 *
 * @example
 * if (!hasSession(request, credentials)) {
 *   sendSignInPage(response, styles, { status: 401 });
 * }
 */
export function hasSession(request: IncomingMessage, credentials: Credentials): boolean {
  const prefix = `${SESSION_COOKIE}=`;
  const cookie = request.headers.cookie?.split(";").map((part) => part.trim()).find((part) => part.startsWith(prefix));

  if (!cookie) {
    return false;
  }

  const [expiresAt = "", signature = ""] = cookie.slice(prefix.length).split(".");
  const given = Buffer.from(signature);
  const expected = Buffer.from(signSession(expiresAt, credentials));
  const hasCorrectSignature = given.length === expected.length && timingSafeEqual(given, expected);

  return hasCorrectSignature && Number(expiresAt) > Date.now();
}

/**
 * Handles the sign-in form. Sets the session cookie and sends the client to the page if the password is correct.
 *
 * @param request The POST request of the sign-in form.
 * @param response The response.
 * @param options The keys of the server and the styles of the sign-in page.
 * @returns A promise that resolves after the response ends.
 *
 * @example
 * await signIn(request, response, { credentials, styles });
 */
export async function signIn(request: IncomingMessage, response: ServerResponse, { credentials, styles }: SignInOptions): Promise<void> {
  // If a browser says that a different site sent the form, refuse the request, because
  // a different site must not use the browser of a user to try passwords.
  const fetchSite = request.headers["sec-fetch-site"];
  const isFromOtherSite = fetchSite !== undefined && fetchSite !== "same-origin";

  if (isFromOtherSite) {
    sendText(response, 403, "Forbidden");
    return;
  }

  // If the `Content-Length` header gives a size above the limit, refuse the request before the server reads the body,
  // because the body is too large. A chunked body from a proxy has no `Content-Length` header, so `readBody` counts the bytes.
  const declaresLargeBody = Number(request.headers["content-length"]) > MAX_SIGN_IN_BODY_BYTES;

  // If the client stops before the end of the body, the read fails. Use no body then, because a failed read must not stop the process.
  const body = declaresLargeBody ? undefined : await readBody(request, MAX_SIGN_IN_BODY_BYTES).catch(() => undefined);

  // The body is absent in 2 cases: it is larger than the limit, or the client stopped before its end.
  const hasNoBody = body === undefined;

  if (hasNoBody) {
    // Destroy the request after the response, so that the server reads no more of the body.
    response.writeHead(413, { "content-type": "text/plain", connection: "close" }).end("The request is too large\n", () => request.destroy());
    return;
  }

  const now = Date.now();

  // Count the attempt before the password check, and count a correct password also,
  // so that many requests at the same time cannot get more checks than the limit.
  const isInLimit = takeSlot(attempts, MAX_ATTEMPTS, ATTEMPT_WINDOW_MS, now);

  if (!isInLimit) {
    response.setHeader("retry-after", Math.ceil((attempts.windowStart + ATTEMPT_WINDOW_MS - now) / 1000));
    sendSignInPage(response, styles, { status: 429, message: LOCKED_MESSAGE });
    return;
  }

  const password = new URLSearchParams(body).get("password") ?? "";

  // Compare the keys in constant time, so that the time of the check tells nothing about the password.
  const isCorrectPassword = timingSafeEqual(deriveCredentials(password).verifier, credentials.verifier);

  if (!isCorrectPassword) {
    sendSignInPage(response, styles, { status: 401, message: INCORRECT_MESSAGE });
    return;
  }

  response.writeHead(303, { location: "/", "set-cookie": createSessionCookie(request, credentials, now) }).end();
}

/**
 * Sends the sign-in page. The page holds no data about the host.
 *
 * @param response The response.
 * @param styles The styles of the sign-in page.
 * @param options The status code, and the error message if the last attempt failed.
 * @returns Nothing.
 *
 * @example
 * sendSignInPage(response, styles, { status: 401 });
 */
export function sendSignInPage(response: ServerResponse, styles: SignInStyles, { status, message = "" }: SendSignInPageOptions): void {
  const invalid = message ? ` aria-invalid="true"` : "";

  // The error line is always in the page, so the form has the same position with and without a message.
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>Sign in</title>
${styles.head}
</head>
<body class="vbg-report">
<main class="vbg-custom-sign-in">
<form method="post" action="${SIGN_IN_PATH}" class="vbg-custom-sign-in-form">
<h1 class="vbg-heading-24">Sign in</h1>
<input type="text" name="username" autocomplete="username" value="sysdump" hidden>
<div class="vbg-field">
<label class="vbg-label" for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required autofocus aria-describedby="sign-in-error"${invalid}>
<div class="vbg-custom-sign-in-status"><p id="sign-in-error" class="vbg-error" role="alert">${escapeHtml(message)}</p></div>
</div>
<button class="vbg-button" type="submit" data-variant="primary">Sign in</button>
</form>
</main>
</body>
</html>
`;

  response.writeHead(status, { "content-type": "text/html; charset=utf-8", "content-security-policy": styles.csp }).end(html);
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
export function hideSessionCookie(value: string): string {
  return value.replace(new RegExp(`${SESSION_COOKIE}=[^;]*`, "g"), `${SESSION_COOKIE}=${REDACTED}`);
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
  // Replace the full value of the variable, because the flag can win with a different password, and the variable then holds a second password.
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
 * Reads the body of a request, and stops when the body is larger than the limit.
 *
 * @param request The request.
 * @param maxBytes The largest permitted body size in bytes.
 * @returns The body as text, or `undefined` if the body is larger than the limit.
 *
 * @example
 * const body = await readBody(request, 4096);
 */
async function readBody(request: IncomingMessage, maxBytes: number): Promise<string | undefined> {
  // Keep the request open when the loop stops early, so that the caller can send a response.
  const incoming: AsyncIterable<Buffer> = request.iterator({ destroyOnReturn: false });
  const chunks: Buffer[] = [];
  let size = 0;

  for await (const chunk of incoming) {
    size += chunk.length;

    if (size > maxBytes) {
      return undefined;
    }

    chunks.push(chunk);
  }

  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Signs the expiry time of a session with the session key.
 *
 * @param expiresAt The expiry time in milliseconds, as the cookie holds it.
 * @param credentials The keys of the server.
 * @returns The signature in base64url.
 *
 * @example
 * const signature = signSession("1765152000000", credentials);
 */
function signSession(expiresAt: string, credentials: Credentials): string {
  return createHmac("sha256", credentials.sessionKey).update(expiresAt).digest("base64url");
}

/**
 * Builds the `Set-Cookie` value for a new session. JavaScript cannot read the cookie, and a different site cannot send it.
 *
 * @param request The sign-in request.
 * @param credentials The keys of the server.
 * @param now The current time in milliseconds.
 * @returns The `Set-Cookie` header value.
 *
 * @example
 * response.setHeader("set-cookie", createSessionCookie(request, credentials, Date.now()));
 */
function createSessionCookie(request: IncomingMessage, credentials: Credentials, now: number): string {
  const expiresAt = String(now + SESSION_SECONDS * 1000);
  const attributes = [`${SESSION_COOKIE}=${expiresAt}.${signSession(expiresAt, credentials)}`, "HttpOnly", "SameSite=Strict", "Path=/", `Max-Age=${SESSION_SECONDS}`];

  // Safari refuses a Secure cookie on http://localhost, so only an HTTPS request gets the Secure attribute.
  if (getForwardedProto(request) === "https") {
    attributes.push("Secure");
  }

  return attributes.join("; ");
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
  // A chain of proxies gives a list. The first item is the protocol of the client.
  const [first = ""] = String(request.headers["x-forwarded-proto"] ?? "").split(",");

  return first.trim().toLowerCase();
}
