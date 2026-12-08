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

// The page shows this text for a value that is an empty string.
const EMPTY_TEXT = "Empty string";

// The page shows the first lines of a longer value, with a control that shows the full value.
const LONG_VALUE_CHARACTERS = 320;

// The text of a probe row before the reader runs the probe.
const NOT_RUN_TEXT = "Not run";

const PROBES_SECTION_ID = "probes";

// The label of the memory limit in the Container section. It names its source, because the Memory section has the "Memory limit" row.
const CGROUP_MEMORY_LIMIT_LABEL = "cgroup memory limit";
const LIMIT_PROBE_COUNT = 4;

const STYLE_PATH = "/style.css";
const SCRIPT_PATH = "/app.js";
const NOSCRIPT_CSS_PATH = "/noscript.css";

// The page runs only the script of this server, so that markup in a header or a variable cannot run a script.
const PAGE_CSP = "script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/** A platform that the summary can name, the variable that shows it, and the variable that holds its region. */
interface Platform {
  name: string;
  variable: string;
  regionVariable?: string;
}

// Each platform sets its variable in the environment of the process. The first match wins.
const PLATFORMS: Platform[] = [
  { name: "Vercel", variable: "VERCEL", regionVariable: "VERCEL_REGION" },
  { name: "AWS Lambda", variable: "AWS_LAMBDA_FUNCTION_NAME", regionVariable: "AWS_REGION" },
  { name: "AWS ECS", variable: "ECS_CONTAINER_METADATA_URI_V4", regionVariable: "AWS_REGION" },
  { name: "Google Cloud Run", variable: "K_SERVICE" },
  { name: "Fly.io", variable: "FLY_APP_NAME", regionVariable: "FLY_REGION" },
  { name: "Railway", variable: "RAILWAY_PROJECT_ID", regionVariable: "RAILWAY_REPLICA_REGION" },
  { name: "Render", variable: "RENDER" },
  { name: "Heroku", variable: "DYNO" },
  { name: "Azure App Service", variable: "WEBSITE_SITE_NAME", regionVariable: "REGION_NAME" },
  { name: "Kubernetes", variable: "KUBERNETES_SERVICE_HOST" },
];

// The region variables that more than one platform uses.
const REGION_VARIABLES = ["AWS_REGION", "AWS_DEFAULT_REGION"];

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

const PAGE_CSS = `/* The sticky bar, the sticky navigation, and the scroll offset use the same heights.
   The values are in pixels, because the root element is above the element that defines the spacing tokens. */
.vbg-custom-page {
  --sysdump-bar-height: 56px;
  --sysdump-nav-height: 0px;
  --sysdump-gutter: max(24px, calc(50vw - 40rem));
  scroll-padding-top: calc(var(--sysdump-bar-height) + var(--sysdump-nav-height) + 24px);
}

@media (prefers-reduced-motion: no-preference) {
  .vbg-custom-page {
    interpolate-size: allow-keywords;
    scroll-behavior: smooth;
  }
}

/* The content shows when the fonts are ready, so that no text changes its size in view. The script sets the attribute.
   If the script does not run, the animation shows the content after 1 second. */
.vbg-custom-page:not([data-fonts]) body > * {
  animation: vbg-custom-show 1ms 1s forwards;
  visibility: hidden;
}

@keyframes vbg-custom-show {
  to {
    visibility: visible;
  }
}

/* The top bar stays in view, so that the filter is one key or one tap away at each scroll position. */
.vbg-custom-bar {
  align-items: center;
  background: var(--vbg-surface-primary);
  block-size: var(--sysdump-bar-height);
  border-block-end: 1px solid var(--vbg-border-subtle);
  display: flex;
  gap: var(--vbg-space-4);
  inset-block-start: 0;
  padding-inline: var(--sysdump-gutter);
  position: sticky;
  z-index: 3;
}

.vbg-custom-brand {
  color: var(--vbg-text-primary);
  flex: none;
  font-weight: var(--vbg-weight-medium);
  text-decoration: none;
}

.vbg-custom-filter {
  flex: 1 1 auto;
  max-inline-size: 30rem;
  min-inline-size: 0;
  position: relative;
}

/* Keeps room at the end of the field for the match count and the key hint. */
.vbg-custom-filter input {
  padding-inline-end: 9.5rem;
}

.vbg-custom-filter input::-webkit-search-cancel-button {
  display: none;
}

.vbg-custom-filter-meta {
  align-items: center;
  color: var(--vbg-text-secondary);
  display: flex;
  font-size: var(--vbg-type-label);
  font-variant-numeric: tabular-nums;
  gap: var(--vbg-space-2);
  inset-block: 0;
  inset-inline-end: var(--vbg-space-2);
  pointer-events: none;
  position: absolute;
}

.vbg-custom-filter-meta > * {
  margin: 0;
}

.vbg-custom-filter-clear {
  pointer-events: auto;
}

/* Small quiet controls: the clear control of the filter, the copy controls of a row, and the control that shows a long value. */
.vbg-custom-small-button {
  font-size: var(--vbg-type-label);
  line-height: var(--vbg-leading-caption);
  min-height: 0;
  padding: 2px var(--vbg-space-2);
}

.vbg-custom-bar-spacer {
  flex: 1 1 0;
}

.vbg-custom-jump {
  flex: none;
}

.vbg-custom-layout {
  padding-block-end: var(--vbg-space-16);
  padding-inline: var(--sysdump-gutter);
}

.vbg-custom-main {
  min-inline-size: 0;
  padding-block-start: var(--vbg-space-8);
}

/* Section navigation. One list is a sticky sidebar on a wide screen and a sticky row on a narrow screen. */
.vbg-custom-nav ol {
  display: grid;
  isolation: isolate;
  list-style: none;
  margin: 0;
  padding: 0;
  position: relative;
}

.vbg-custom-nav li {
  margin: 0;
}

/* Each item has a fixed height, so that the list has the same height before and after the fonts load. */
.vbg-custom-nav a {
  align-items: center;
  block-size: 30px;
  border-radius: var(--vbg-radius-small);
  color: var(--vbg-text-secondary);
  display: flex;
  font-size: var(--vbg-type-compact);
  gap: var(--vbg-space-3);
  justify-content: space-between;
  line-height: var(--vbg-leading-compact);
  padding: 0 var(--vbg-space-3);
  text-decoration: none;
  transition: color 120ms ease;
}

.vbg-custom-nav a:hover,
.vbg-custom-nav a[aria-current="true"] {
  color: var(--vbg-text-primary);
}

.vbg-custom-nav a[data-empty="true"] {
  opacity: 0.5;
}

.vbg-custom-nav-count {
  font-size: var(--vbg-type-label);
  font-variant-numeric: tabular-nums;
}

/* The marker moves to the section in view. Its position and size come from the script.
   The selector is as specific as the item selector above, so that the marker stays out of the list flow. */
.vbg-custom-nav li.vbg-custom-nav-marker {
  background: var(--vbg-surface-secondary);
  border: 1px solid var(--vbg-border-subtle);
  border-radius: var(--vbg-radius-small);
  block-size: var(--sysdump-marker-height, 0);
  inline-size: var(--sysdump-marker-width, 0);
  inset-block-start: 0;
  inset-inline-start: 0;
  opacity: var(--sysdump-marker-opacity, 0);
  pointer-events: none;
  position: absolute;
  transform: translate(var(--sysdump-marker-x, 0), var(--sysdump-marker-y, 0));
  transition: transform 180ms cubic-bezier(0.2, 0, 0, 1), inline-size 180ms cubic-bezier(0.2, 0, 0, 1), opacity 120ms ease;
  z-index: -1;
}

.vbg-custom-nav-help {
  border-block-start: 1px solid var(--vbg-border-subtle);
  color: var(--vbg-text-secondary);
  display: grid;
  font-size: var(--vbg-type-label);
  gap: var(--vbg-space-2);
  line-height: var(--vbg-leading-caption);
  margin-block-start: var(--vbg-space-4);
  padding: var(--vbg-space-4) var(--vbg-space-3) 0;
}

.vbg-custom-nav-help > * {
  margin: 0;
}

.vbg-custom-nav-help dl {
  column-gap: var(--vbg-space-3);
  display: grid;
  grid-template-columns: auto 1fr;
  row-gap: var(--vbg-space-1);
}

.vbg-custom-nav-help dt,
.vbg-custom-nav-help dd {
  margin: 0;
}

@media (min-width: 1000px) {
  .vbg-custom-layout {
    align-items: start;
    column-gap: var(--vbg-space-12);
    display: grid;
    grid-template-columns: 13.5rem minmax(0, 1fr);
  }

  .vbg-custom-nav {
    inset-block-start: calc(var(--sysdump-bar-height) + var(--vbg-space-8));
    margin-block-start: var(--vbg-space-8);
    max-block-size: calc(100dvh - var(--sysdump-bar-height) - var(--vbg-space-12));
    overflow-y: auto;
    position: sticky;
  }
}

@media (max-width: 999px) {
  .vbg-custom-page {
    --sysdump-nav-height: 45px;
    --sysdump-gutter: 16px;
  }

  .vbg-custom-bar {
    gap: var(--vbg-space-2);
  }

  .vbg-custom-brand,
  .vbg-custom-key-hint,
  .vbg-custom-bar-spacer,
  .vbg-custom-nav-help {
    display: none;
  }

  .vbg-custom-filter {
    max-inline-size: none;
  }

  .vbg-custom-filter input {
    padding-inline-end: 6.5rem;
  }

  /* The row fades at its end, which shows that more sections follow. */
  .vbg-custom-nav {
    background: var(--vbg-surface-primary);
    block-size: var(--sysdump-nav-height);
    mask-image: linear-gradient(to right, #000 calc(100% - 40px), transparent);
    border-block-end: 1px solid var(--vbg-border-subtle);
    inset-block-start: var(--sysdump-bar-height);
    margin-inline: calc(-1 * var(--sysdump-gutter));
    overflow-x: auto;
    overscroll-behavior-inline: contain;
    position: sticky;
    scrollbar-width: none;
    z-index: 2;
  }

  .vbg-custom-nav ol {
    display: flex;
    inline-size: max-content;
    padding: 6px var(--sysdump-gutter);
  }

  .vbg-custom-nav a {
    block-size: 32px;
    gap: var(--vbg-space-2);
    white-space: nowrap;
  }
}

/* Opening: the title, the view controls, and the facts that a reader looks for first. */
.vbg-custom-opening {
  display: grid;
  gap: var(--vbg-space-6);
}

.vbg-custom-opening > *,
.vbg-custom-opening-head > *,
.vbg-custom-view > * {
  margin: 0;
}

.vbg-custom-opening-head {
  display: grid;
  gap: var(--vbg-space-2);
}

.vbg-custom-view {
  align-items: center;
  display: flex;
  flex-wrap: wrap;
  gap: var(--vbg-space-3) var(--vbg-space-6);
  justify-content: space-between;
}

.vbg-custom-view-state {
  color: var(--vbg-text-secondary);
  font-size: var(--vbg-type-compact);
  line-height: var(--vbg-leading-compact);
  max-inline-size: 34rem;
}

.vbg-custom-view-state strong {
  color: var(--vbg-text-primary);
  font-weight: var(--vbg-weight-medium);
}

.vbg-custom-view-actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--vbg-space-2);
}

/* These controls are secondary, so on a touch screen they keep the compact height and do not fill the first screen. */
.vbg-custom-view-actions > * {
  min-height: 36px;
}

.vbg-custom-summary {
  border-block: 1px solid var(--vbg-border-subtle);
  display: grid;
  gap: var(--vbg-space-6);
  grid-template-columns: repeat(2, minmax(0, 1fr));
  margin: 0;
  padding-block: var(--vbg-space-6);
}

@media (min-width: 720px) {
  .vbg-custom-summary {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
}

.vbg-custom-summary-item {
  align-content: start;
  display: grid;
  gap: var(--vbg-space-1);
  min-inline-size: 0;
}

.vbg-custom-summary-item > * {
  margin: 0;
}

.vbg-custom-summary-item dt {
  color: var(--vbg-text-secondary);
  font-size: var(--vbg-type-compact);
  line-height: var(--vbg-leading-compact);
}

.vbg-custom-summary-value {
  color: var(--vbg-text-primary);
  font-size: var(--vbg-type-subsection);
  font-weight: var(--vbg-weight-heading);
  letter-spacing: -0.02em;
  line-height: var(--vbg-leading-subsection);
}

.vbg-custom-summary-value a {
  text-decoration: none;
}

.vbg-custom-summary-value a:hover {
  text-decoration: underline;
}

.vbg-custom-summary-detail {
  color: var(--vbg-text-secondary);
  font-size: var(--vbg-type-label);
  line-height: var(--vbg-leading-caption);
}

/* Keeps each summary text on one line, so a long hostname or OS name cannot push the grid out of line. The tables show the full value. */
.vbg-custom-fit {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Sections. Each section is a details element, so a reader can collapse it also with no script. */
.vbg-custom-section {
  scroll-margin-top: 0;
}

.vbg-custom-details > summary {
  align-items: baseline;
  cursor: pointer;
  display: flex;
  gap: var(--vbg-space-3);
  list-style: none;
  padding-block: var(--vbg-space-2);
}

.vbg-custom-details > summary::-webkit-details-marker {
  display: none;
}

.vbg-custom-details > summary > * {
  margin: 0;
}

/* The chevron points right for a closed section and down for an open section. */
.vbg-custom-details > summary::before {
  align-self: center;
  border-block-end: 1.5px solid var(--vbg-text-secondary);
  border-inline-end: 1.5px solid var(--vbg-text-secondary);
  block-size: 0.5rem;
  content: "";
  flex: none;
  inline-size: 0.5rem;
  margin-inline: 2px var(--vbg-space-1);
  transform: rotate(-45deg);
  transition: transform 150ms ease;
}

.vbg-custom-details[open] > summary::before {
  transform: rotate(45deg) translate(-2px, -2px);
}

.vbg-custom-section-count {
  color: var(--vbg-text-secondary);
  font-size: var(--vbg-type-label);
  font-variant-numeric: tabular-nums;
}

.vbg-custom-permalink {
  color: var(--vbg-text-secondary);
  font-size: var(--vbg-type-compact);
  opacity: 0;
  text-decoration: none;
}

.vbg-custom-details > summary:hover .vbg-custom-permalink,
.vbg-custom-permalink:focus-visible {
  opacity: 1;
}

@media (prefers-reduced-motion: no-preference) {
  .vbg-custom-details::details-content {
    block-size: 0;
    overflow: clip;
    transition: block-size 200ms cubic-bezier(0.2, 0, 0, 1), content-visibility 200ms allow-discrete;
  }

  .vbg-custom-details[open]::details-content {
    block-size: auto;
  }
}

.vbg-custom-section-body {
  display: grid;
  gap: var(--vbg-space-4);
  padding-block-start: var(--vbg-space-2);
}

.vbg-custom-section-body > * {
  margin: 0;
}

/* Gives every table the same column split, so values line up from one section to the next. */
.vbg-custom-table {
  border-collapse: collapse;
  inline-size: 100%;
  table-layout: fixed;
}

.vbg-custom-key-col {
  width: 30%;
}

/* The key and the value columns use the full width, so the column of the copy controls gets no width. */
.vbg-custom-value-col {
  width: 70%;
}

.vbg-custom-row {
  position: relative;
  scroll-margin-top: 0;
}

@media (min-width: 720px) {
  /* The page is a lookup table with some hundred rows, so the rows are compact. */
  .vbg-custom-row > th,
  .vbg-custom-row > td {
    padding-block: var(--vbg-space-2);
    vertical-align: baseline;
  }

  /* Keeps the end of the value clear of the copy controls, which show above the end of the row. */
  .vbg-custom-row > .vbg-custom-value {
    padding-inline-end: 11.5rem;
  }

  .vbg-custom-row > .vbg-custom-actions {
    padding: 0;
  }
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
  text-align: start;
}

/* Text that is not data: an empty value, the reason for an absent value, and a probe that did not run. */
.vbg-custom-empty {
  color: var(--vbg-text-secondary);
  font-style: italic;
}

/* Marks the row under the pointer or with the keyboard focus, so the eye can follow it across the gap between key and value. */
.vbg-custom-row:hover,
.vbg-custom-row:focus-within {
  background: var(--vbg-surface-secondary);
}

/* Each key links to its row, so a reader can copy a deep link. */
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

@keyframes vbg-custom-flash {
  from {
    background: var(--vbg-border-strong);
  }
}

@media (prefers-reduced-motion: no-preference) {
  .vbg-custom-row:target {
    animation: vbg-custom-flash 900ms ease-out;
  }
}

/* A long value shows 4 lines. The control below it shows the full value. */
.vbg-custom-clamp {
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 4;
  display: -webkit-box;
  overflow: hidden;
}

.vbg-custom-clamp[data-open="true"] {
  display: block;
}

.vbg-custom-more {
  margin-block-start: var(--vbg-space-2);
}

/* A probe value keeps the height of 2 lines, so a result that arrives later moves no content. The title holds the full text. */
.vbg-custom-reserved {
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  block-size: 2lh;
  display: -webkit-box;
  overflow: hidden;
}

/* The copy controls of a row. On a wide screen they show at the end of the row for the pointer and the keyboard focus, so they use no column. */
.vbg-custom-actions {
  border: 0;
  display: flex;
  gap: var(--vbg-space-1);
  inset-block-start: 6px;
  inset-inline-end: var(--vbg-space-2);
  opacity: 0;
  padding: 0;
  position: absolute;
  width: auto;
}

.vbg-custom-row:hover .vbg-custom-actions,
.vbg-custom-row:focus-within .vbg-custom-actions {
  opacity: 1;
}

.vbg-custom-copy[data-copied="true"] {
  border-color: var(--vbg-border-strong);
}

@media (max-width: 719px) {
  /* On a narrow screen the key is above its value, and the copy controls are at the end of the key line. */
  .vbg-custom-table,
  .vbg-custom-table tbody {
    display: block;
  }

  .vbg-custom-table colgroup {
    display: none;
  }

  .vbg-custom-row {
    align-items: center;
    border-block-end: 1px solid var(--vbg-border-subtle);
    column-gap: var(--vbg-space-2);
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    padding-block: var(--vbg-space-3);
  }

  .vbg-custom-row > * {
    border: 0;
    padding: 0;
  }

  .vbg-custom-key {
    font-size: var(--vbg-type-label);
    line-height: var(--vbg-leading-caption);
  }

  .vbg-custom-value {
    grid-column: 1 / -1;
    grid-row: 2;
    margin-block-start: var(--vbg-space-1);
  }

  .vbg-custom-actions {
    opacity: 1;
    position: static;
  }

  /* Each row shows its copy controls on a narrow screen, so the controls are small and have the secondary color. The data stays the first thing that the eye finds. */
  .vbg-custom-copy {
    color: var(--vbg-text-secondary);
    min-height: 28px;
  }
}

/* On a touch screen there is no pointer hover, so the copy controls always show. */
@media (hover: none) {
  .vbg-custom-actions {
    opacity: 1;
  }
}

/* On-demand probes. The status line keeps 2 lines, so a result that arrives later moves no content. */
.vbg-custom-probe {
  display: grid;
  gap: var(--vbg-space-3);
}

.vbg-custom-probe > *,
.vbg-custom-probe-text > * {
  margin: 0;
}

.vbg-custom-probe-text {
  display: grid;
  gap: var(--vbg-space-1);
}

.vbg-custom-probe-controls {
  align-items: end;
  display: flex;
  flex-wrap: wrap;
  gap: var(--vbg-space-3);
}

.vbg-custom-probe-controls .vbg-field {
  inline-size: 12rem;
}

.vbg-custom-probe-status {
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  block-size: calc(2 * var(--vbg-leading-compact));
  color: var(--vbg-text-secondary);
  display: -webkit-box;
  font-size: var(--vbg-type-compact);
  line-height: var(--vbg-leading-compact);
  overflow: hidden;
}

.vbg-custom-probe-status[data-state="pass"],
.vbg-custom-probe-status[data-state="fail"] {
  color: var(--vbg-text-primary);
}

.vbg-custom-probes {
  display: grid;
  gap: var(--vbg-space-8);
}

.vbg-custom-probes > .vbg-custom-probe + .vbg-custom-probe {
  border-block-start: 1px solid var(--vbg-border-subtle);
  padding-block-start: var(--vbg-space-8);
}

@media (min-width: 720px) {
  .vbg-custom-probes > .vbg-custom-probe {
    column-gap: var(--vbg-space-8);
    grid-template-columns: minmax(0, 1fr) auto;
  }

  .vbg-custom-probes .vbg-custom-probe-status {
    grid-column: 1 / -1;
  }
}

/* The text that shows when no row matches the filter. */
.vbg-custom-no-match {
  color: var(--vbg-text-secondary);
  padding-block: var(--vbg-space-12);
}

/* Jump dialog. */
.vbg-custom-palette {
  background: var(--vbg-surface-primary);
  border: 1px solid var(--vbg-border-default);
  border-radius: var(--vbg-radius);
  color: var(--vbg-text-primary);
  inline-size: min(40rem, calc(100vw - 2 * var(--vbg-space-4)));
  inset-block-start: 12dvh;
  margin-block: 0;
  max-block-size: min(34rem, 76dvh);
  overflow: hidden;
  padding: 0;
}

.vbg-custom-palette[open] {
  display: flex;
  flex-direction: column;
}

.vbg-custom-palette::backdrop {
  background: color-mix(in srgb, var(--vbg-surface-contrast) 55%, transparent);
}

@media (prefers-reduced-motion: no-preference) {
  .vbg-custom-palette[open] {
    transition: opacity 140ms ease, transform 140ms ease;

    @starting-style {
      opacity: 0;
      transform: translateY(-6px);
    }
  }
}

.vbg-custom-palette-field {
  border-block-end: 1px solid var(--vbg-border-subtle);
  flex: none;
  padding: var(--vbg-space-3);
}

.vbg-custom-palette-list {
  flex: 1 1 auto;
  list-style: none;
  margin: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  padding: var(--vbg-space-2);
}

.vbg-custom-palette-option {
  border-radius: var(--vbg-radius-small);
  cursor: pointer;
  display: grid;
  gap: 0 var(--vbg-space-3);
  grid-template-columns: minmax(0, 1fr) auto;
  margin: 0;
  padding: var(--vbg-space-2) var(--vbg-space-3);
}

.vbg-custom-palette-option[aria-selected="true"] {
  background: var(--vbg-surface-secondary);
  outline: 1px solid var(--vbg-border-default);
}

.vbg-custom-palette-option > * {
  margin: 0;
}

.vbg-custom-palette-meta {
  color: var(--vbg-text-secondary);
  font-size: var(--vbg-type-label);
  line-height: var(--vbg-leading-caption);
}

.vbg-custom-palette-value {
  color: var(--vbg-text-secondary);
  font-size: var(--vbg-type-label);
  grid-column: 1 / -1;
  line-height: var(--vbg-leading-caption);
}

.vbg-custom-palette-foot {
  border-block-start: 1px solid var(--vbg-border-subtle);
  color: var(--vbg-text-secondary);
  display: flex;
  flex: none;
  flex-wrap: wrap;
  font-size: var(--vbg-type-label);
  gap: var(--vbg-space-2) var(--vbg-space-4);
  line-height: var(--vbg-leading-caption);
  margin: 0;
  padding: var(--vbg-space-2) var(--vbg-space-4);
}

/* Confirms an action, such as a copy. The text is also a live region for a screen reader. */
.vbg-custom-toast {
  background: var(--vbg-surface-contrast);
  border-radius: var(--vbg-radius-small);
  color: var(--vbg-text-on-contrast);
  font-size: var(--vbg-type-compact);
  inline-size: fit-content;
  inset-block-end: var(--vbg-space-6);
  inset-inline: 0;
  line-height: var(--vbg-leading-compact);
  margin: 0 auto;
  max-inline-size: calc(100vw - 2 * var(--vbg-space-4));
  opacity: 0;
  padding: var(--vbg-space-2) var(--vbg-space-3);
  pointer-events: none;
  position: fixed;
  transform: translateY(4px);
  transition: opacity 140ms ease, transform 140ms ease;
  z-index: 5;
}

.vbg-custom-toast[data-visible="true"] {
  opacity: 1;
  transform: none;
}

/* The control that goes back to the top shows after the reader scrolls down. It is fixed, so it moves no content. */
.vbg-custom-top {
  gap: var(--vbg-space-2);
  inset-block-end: var(--vbg-space-6);
  inset-inline-end: max(var(--vbg-space-4), calc(var(--sysdump-gutter) - var(--vbg-space-16)));
  opacity: 0;
  pointer-events: none;
  position: fixed;
  transition: opacity 140ms ease;
  z-index: 4;
}

.vbg-custom-top[data-visible="true"] {
  opacity: 1;
  pointer-events: auto;
}

@media (max-width: 999px) {
  /* On a narrow screen the control shows only the arrow, so that it covers less of the content. */
  .vbg-custom-top {
    inline-size: 40px;
    min-height: 40px;
    padding: 0;
  }

  .vbg-custom-top-text {
    display: none;
  }
}`;

const NOSCRIPT_CSS = `/* With no script, show each long value in full and hide each control that needs the script. */
.vbg-custom-clamp {
  display: block;
}

[data-needs-script] {
  display: none !important;
}

/* With no script, nothing reports that the fonts are ready, so show the content at once. */
.vbg-custom-page:not([data-fonts]) body > * {
  animation: none;
  visibility: visible;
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

// The client functions, which the server sends to the browser as the text of /app.js.
const CLIENT_FUNCTIONS = [clientStart, clientToast, clientCopy, clientReadRow, clientSyncUrl, clientFilter, clientReveal, clientIsShown, clientScrollWhenShown, clientScrollNear, clientGoTo, clientSections, clientNavigation, clientPalette, clientCopyControls, clientLongValues, clientRunProbe, clientProbes, clientKeyboard];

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

// If a request has an `Upgrade` header for a path that is not the WebSocket probe, answer it as a request with no `Upgrade` header,
// because a client such as `curl --http2` sends `Upgrade: h2c` with a request for the page. Node.js 24.9 and later read this option.
const isWebSocketPath = (request: IncomingMessage) => new URL(request.url ?? "/", "http://localhost").pathname === WEBSOCKET_PATH;

const server = createServer({ shouldUpgradeCallback: isWebSocketPath }, async (request, response) => {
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

  // If the `Content-Length` header gives a size above the limit, refuse the request before the server reads the body,
  // because the body is too large. A chunked body from a proxy has no `Content-Length` header, so `readBody` counts the bytes.
  const declaresLargeBody = Number(request.headers["content-length"]) > MAX_SIGN_IN_BODY_BYTES;

  // If the client stops before the end of the body, the read fails. Use no body then, because a failed read must not stop the process.
  const body = declaresLargeBody ? undefined : await readBody(request, MAX_SIGN_IN_BODY_BYTES).catch(() => undefined);

  if (body === undefined) {
    // Destroy the request after the response, so that the server reads no more of the body.
    response.writeHead(413, { "content-type": "text/plain", connection: "close" }).end("The request is too large\n", () => request.destroy());
    return;
  }

  const now = Date.now();

  if (!takeAttempt(now)) {
    response.setHeader("retry-after", Math.ceil((attempts.windowStart + ATTEMPT_WINDOW_MS - now) / 1000));
    sendSignInPage(response, { status: 429, message: LOCKED_MESSAGE });
    return;
  }

  const password = new URLSearchParams(body).get("password") ?? "";

  if (!isCorrectPassword(password)) {
    sendSignInPage(response, { status: 401, message: INCORRECT_MESSAGE });
    return;
  }

  response.writeHead(303, { location: "/", "set-cookie": createSessionCookie(request, now) }).end();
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
 * Downloads the brand stylesheet and the Latin Geist fonts once at startup, and serves them from this server in one stylesheet.
 * A same-origin stylesheet in <head> blocks the first paint, and the fonts are in the stylesheet,
 * so the page shows no flash of unstyled text. If the download fails, the page links to the remote files.
 */
async function loadAssets(): Promise<Assets> {
  try {
    const [brandCss, fontsCss] = await Promise.all([fetchText(BRAND_CSS_URL), fetchText(FONTS_CSS_URL, BROWSER_USER_AGENT)]);
    const faces = [...fontsCss.matchAll(/\/\* latin \*\/\s*(@font-face\s*\{[^}]*\})/g)].map((match) => match[1] ?? "");
    const fonts = await Promise.all(faces.map(downloadFontFace));
    const files = new Map<string, Asset>();

    // The stylesheet holds the fonts as data URLs. A stylesheet in <head> blocks the first paint, so the first paint has the fonts
    // and no text changes its size later.
    const inlineFaces = fonts.map((font) => font.face.replace(font.path, `data:font/woff2;base64,${font.body.toString("base64")}`));
    const css = [...inlineFaces, brandCss, PAGE_CSS].join("\n");
    files.set(STYLE_PATH, { type: "text/css; charset=utf-8", body: css });
    addPageFiles(files);

    // The sign-in page holds its styles and its font inline, so a client with no session makes no other request.
    const sansFace = inlineFaces.find((face) => face.includes("'Geist'")) ?? "";
    const signInCss = [sansFace, brandCss, SIGN_IN_CSS].join("\n");
    const signIn = { head: `<style>${signInCss}</style>`, csp: buildSignInCsp(hashStyle(signInCss), "data:") };

    return { head: `<link rel="stylesheet" href="${toVersionedPath(STYLE_PATH, css)}">`, files, signIn };
  } catch (error) {
    console.warn(`Cannot download the styles, so the page links to the remote files: ${String(error)}`);

    const head = `${REMOTE_LINKS}\n<style>${SIGN_IN_CSS}</style>`;
    const csp = buildSignInCsp(`https://vercel.com https://fonts.googleapis.com ${hashStyle(SIGN_IN_CSS)}`, "https://fonts.gstatic.com");

    const files = new Map<string, Asset>();
    addPageFiles(files);

    return { head: REMOTE_HEAD, files, signIn: { head, csp } };
  }
}

/**
 * Adds a version to the path of a file. The browser keeps a file for 1 day, so a new version of the file needs a new URL.
 *
 * @param path The path of the file.
 * @param body The content of the file.
 * @returns The path with a query that changes when the content changes.
 *
 * @example
 * toVersionedPath("/app.js", script); // "/app.js?v=3f2a9c1b"
 */
function toVersionedPath(path: string, body: string): string {
  return `${path}?v=${createHash("sha256").update(body).digest("hex").slice(0, 8)}`;
}

/**
 * Adds the browser script and the stylesheet for a browser with no script to the files that the server serves.
 * These files come from this source file, so the server has them also when the style download fails.
 *
 * @param files The files of the server. The function adds 2 entries.
 * @returns Nothing.
 *
 * @example
 * addPageFiles(files);
 */
function addPageFiles(files: Map<string, Asset>): void {
  // An arrow function around the text keeps the names of the client functions out of the global scope of the page.
  const script = `"use strict";\n(() => {\n${CLIENT_FUNCTIONS.map(String).join("\n\n")}\n\nclientStart();\n})();\n`;

  files.set(SCRIPT_PATH, { type: "text/javascript; charset=utf-8", body: script });
  files.set(NOSCRIPT_CSS_PATH, { type: "text/css; charset=utf-8", body: NOSCRIPT_CSS });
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
  const view = readPageView(context.url);
  const html = renderPage(view.isRedacted ? redactSections(sections) : sections, snapshot, view);

  context.response.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-security-policy": PAGE_CSP }).end(html);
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
  /** The facts that a reader looks for first, such as the region and the usable memory in bytes. The sections hold the sources. */
  summary: Record<string, JsonValue>;
  /** The routes of the on-demand probes. The snapshot has no probe result, because a probe sends requests to other hosts. */
  probes: Record<string, string>;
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
  const entries = sections.map(withNoProbeRows).map((section) => {
    const keys = toJsonKeys(section);
    const values = section.rows.map((row, index): [string, JsonValue] => [keys[index] ?? row.label, toJsonValue(row)]);

    return [section.id, Object.fromEntries(values)];
  });

  const summary = Object.assign({}, ...buildSummary(snapshot, { isRedacted }).map((item) => item.facts));
  const probes = { outbound: "/network", clock: "/clock" };

  return { schemaVersion: JSON_SCHEMA_VERSION, collectedAt: snapshot.collectedAt, redacted: isRedacted, summary, probes, sections: Object.fromEntries(entries) };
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
 * formatEgress({ ip: "203.0.113.7", dataCenter: "SFO", country: "US" }, result); // "203.0.113.7 (seen by Cloudflare SFO, US)"
 */
function formatEgress(egress: Egress | null, result: TimedRequest): string {
  if (!egress) {
    return `No address: the request failed after ${formatCount(result.totalMs)} ms (${result.error ?? `status ${result.status}`})`;
  }

  return `${egress.ip} (seen by Cloudflare ${egress.dataCenter}, ${egress.country})`;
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

  const targetHosts = NETWORK_TARGETS.map((target) => new URL(target.url).hostname.replace(/^\[|\]$/g, "")).join(", ");
  const outboundRows: Row[] = [
    { label: "DNS resolvers", value: getServers().join(", ") || "None", raw: getServers() },
    { label: "Egress IPv4", value: NOT_RUN_TEXT, probe: "egressIpv4" },
    { label: "Egress IPv6", value: NOT_RUN_TEXT, probe: "egressIpv6" },
    { label: `DNS lookup of ${DNS_PROBE_HOST}`, value: NOT_RUN_TEXT, probe: "dns" },
    ...NETWORK_TARGETS.map((target) => ({ label: target.label, value: NOT_RUN_TEXT, probe: target.id })),
  ];
  const outboundProbe: ProbePanel = {
    route: "/network",
    action: "Run the outbound probe",
    description: `The probe sends ${NETWORK_TARGETS.length} HTTPS requests from this host to ${targetHosts}, and 1 DNS lookup. Cloudflare reports the egress address. Each request stops after ${OUTBOUND_TIMEOUT_MS / 1000} s. The page sends no request to a different host until you run the probe.`,
  };
  const clockProbe: ProbePanel = {
    route: "/clock",
    action: "Measure the clock skew",
    description: `The probe sends 1 HTTPS request from this host to ${new URL(CLOCK_URL).hostname} and compares its Date header with the clock of this host. The header has a resolution of 1 s, so the accuracy is approximately 0.5 s.`,
  };

  return [
    { id: "headers", title: "Headers", keyLabel: "Header", rows: headerRows, mono: true },
    { id: "env", title: "Environment", keyLabel: "Variable", rows: snapshot.env, mono: true },
    { id: "instance", title: "Instance", keyLabel: "Field", rows: snapshot.instance, mono: false },
    { id: "cpu", title: "CPU", keyLabel: "CPU", rows: snapshot.cpu.cores, mono: true },
    { id: "memory", title: "Memory", keyLabel: "Measure", rows: snapshot.memory, mono: false },
    { id: "filesystem", title: "Filesystem", keyLabel: "Path", rows: snapshot.filesystem, mono: true },
    { id: "container", title: "Container", keyLabel: "Field", rows: snapshot.container, mono: false },
    { id: "security", title: "Security", keyLabel: "Field", rows: snapshot.security, mono: false },
    { id: "network", title: "Network", keyLabel: "Interface", rows: snapshot.network, mono: true },
    { id: "outbound", title: "Outbound network", keyLabel: "Field", rows: outboundRows, mono: false, probe: outboundProbe },
    { id: "clock", title: "Clock", keyLabel: "Field", rows: [...snapshot.clock, { label: "Clock skew", value: NOT_RUN_TEXT, probe: "clockSkew" }], mono: false, probe: clockProbe },
    { id: "os", title: "OS", keyLabel: "Field", rows: snapshot.os, mono: false },
    { id: "kernel", title: "Kernel", keyLabel: "Field", rows: snapshot.uname, mono: false },
    { id: "process", title: "Process", keyLabel: "Field", rows: snapshot.process, mono: false },
    { id: "runtime", title: "Runtime", keyLabel: "Field", rows: snapshot.runtime, mono: false },
    { id: "versions", title: "Versions", keyLabel: "Component", rows: snapshot.versions, mono: true },
    { id: "binaries", title: "Binaries", keyLabel: "Program", rows: snapshot.binaries, mono: true },
  ];
}

/** The state of the page that the URL holds, so that a link gives the same view to a second reader. */
interface PageView {
  /** `true` if the secret values show as `[redacted]`. */
  isRedacted: boolean;
  /** The filter text. The page shows only the rows that have this text. */
  query: string;
  /** The IDs of the sections that are collapsed. */
  collapsed: ReadonlySet<string>;
}

/** The on-demand action of a section. The page shows its button above the rows that the probe fills. */
interface ProbePanel {
  /** The route that runs the probe and gives the JSON result. */
  route: string;
  /** The label of the button. */
  action: string;
  /** Says what the probe sends, and to which hosts. */
  description: string;
}

interface Section {
  id: string;
  title: string;
  keyLabel: string;
  rows: Row[];
  mono: boolean;
  probe?: ProbePanel;
}

/** One fact of the summary at the top of the page. */
interface SummaryItem {
  label: string;
  value: string;
  detail: string;
  /** The machine values for the summary of the JSON output. */
  facts: Record<string, JsonValue>;
  /** The name of the probe result that fills the item. The item has no data until the reader runs the probe. */
  probe?: string;
  /** The ID of the row that holds the full value. */
  href: string;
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
 * Finds the platform that runs the process, from the variables that each platform sets.
 *
 * @returns The name of the platform and the region, each with the name of its variable. A value is `undefined` if no known variable is set.
 *
 * @example
 * detectPlatform(); // { name: "Vercel", variable: "VERCEL", region: "iad1", regionVariable: "VERCEL_REGION" }
 */
function detectPlatform(): { name?: string; variable?: string; region?: string; regionVariable?: string } {
  const platform = PLATFORMS.find((candidate) => process.env[candidate.variable]);
  const regionVariable = [platform?.regionVariable, ...REGION_VARIABLES].find((variable) => variable !== undefined && process.env[variable]);
  const region = regionVariable ? process.env[regionVariable] : undefined;

  return { name: platform?.name, variable: platform?.variable, region, regionVariable };
}

/** The options of `buildSummary`. */
interface BuildSummaryOptions {
  isRedacted: boolean;
}

/**
 * Builds the summary: the 8 facts that a reader looks for first. Each fact links to the row with the full value.
 * The egress address has no value until the reader runs the outbound probe, because the page sends no request to a different host by itself.
 *
 * @param snapshot The system data for this request.
 * @param options The view of the summary.
 * @returns The items of the summary.
 *
 * @example
 * buildSummary(snapshot, { isRedacted: false })[2]; // { label: "Memory", facts: { usableMemory: 536870912 }, value: "512.00 MiB", detail: "Memory limit. Host: 2.00 GiB", href: "#memory-Memory-limit" }
 */
function buildSummary(snapshot: SystemSnapshot, { isRedacted }: BuildSummaryOptions): SummaryItem[] {
  const platform = detectPlatform();
  const osName = findRow(snapshot.os, ["PRETTY_NAME", "ProductName"]);
  const osVersion = findRow(snapshot.os, ["ProductVersion"]);
  const osLabel = [osName, osVersion].filter(Boolean).join(" ") || os.platform();
  const memoryLimitRow = snapshot.memory.find((row) => row.label === "Memory limit");
  const memoryLimit = typeof memoryLimitRow?.raw === "number" ? memoryLimitRow.raw : undefined;
  const cpuQuotaRow = snapshot.container.find((row) => row.label === "CPU quota");
  const cpuQuota = typeof cpuQuotaRow?.raw === "number" ? cpuQuotaRow.raw : undefined;
  const startType = snapshot.instance.find((row) => row.label === "Start type");
  const requestCount = snapshot.instance.find((row) => row.label === "Request count");

  const items: SummaryItem[] = [
    { label: "Platform", facts: { platform: platform.name ?? null }, value: platform.name ?? "Not detected", detail: platform.variable ? `From the variable ${platform.variable}` : "No known platform variable is set", href: platform.variable ? `#env-${platform.variable}` : "#env" },
    { label: "Region", facts: { region: platform.region ?? null }, value: platform.region ?? "Not available", detail: platform.regionVariable ? `From the variable ${platform.regionVariable}` : "No region variable is set", href: platform.regionVariable ? `#env-${platform.regionVariable}` : "#env" },
    { label: "Memory", facts: { usableMemory: memoryLimit ?? snapshot.memoryTotal }, value: formatBytes(memoryLimit ?? snapshot.memoryTotal), detail: memoryLimit === undefined ? "Total of the host, no limit" : `Memory limit. Host: ${formatBytes(snapshot.memoryTotal)}`, href: memoryLimit === undefined ? "#memory-Total" : "#memory-Memory-limit" },
    { label: "CPUs", facts: { usableCpus: cpuQuota ?? snapshot.cpu.count }, value: cpuQuota === undefined ? String(snapshot.cpu.count) : cpuQuota.toFixed(2), detail: cpuQuota === undefined ? snapshot.cpu.model : `CPU quota. Host: ${snapshot.cpu.count} CPUs`, href: cpuQuota === undefined ? "#cpu" : "#container-CPU-quota" },
    { label: "Instance", facts: { instanceId: instance.id, uptime: process.uptime() }, value: instance.id, detail: `Up ${formatDuration(process.uptime())}. ${startType?.raw === "cold" ? "Cold start" : "Warm start"}, request ${requestCount?.value ?? ""}`, href: "#instance-Instance-ID" },
    { label: "Egress IP", facts: {}, value: NOT_RUN_TEXT, detail: "Run the outbound probe", href: "#outbound", probe: "egress" },
    { label: "Node.js", facts: { node: process.versions.node }, value: process.versions.node, detail: `${os.platform()} ${os.arch()}`, href: "#runtime-Node.js-version" },
    { label: "OS", facts: { os: osLabel }, value: osLabel, detail: `${os.type()} ${os.release()}`, href: "#os" },
  ];

  return isRedacted ? items.map(redactSummaryItem) : items;
}

/**
 * Replaces each secret shape in a summary item, because the summary copies values from the environment, such as the region.
 *
 * @param item The summary item.
 * @returns The item with no secret shape in its texts and its machine values.
 *
 * @example
 * redactSummaryItem({ label: "Region", value: "0123456789abcdef0123456789abcdef", detail: "", facts: {}, href: "#env" }).value; // "[redacted]"
 */
function redactSummaryItem(item: SummaryItem): SummaryItem {
  const facts = Object.fromEntries(Object.entries(item.facts).map(([key, value]) => [key, redactJson(value)]));

  return { ...item, value: redactText(item.value), detail: redactText(item.detail), facts };
}

/**
 * Renders the full HTML page. Every value goes through `escapeHtml`, because headers and environment values can hold markup.
 *
 * @param sections The sections of the page.
 * @param snapshot The system data for this request.
 * @param view The view from the URL.
 * @returns The HTML document.
 *
 * @example
 * response.end(renderPage(buildSections(request.headers, snapshot), snapshot, readPageView(url)));
 */
function renderPage(sections: Section[], snapshot: SystemSnapshot, view: PageView): string {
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

  const summary = buildSummary(snapshot, { isRedacted: view.isRedacted }).map(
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
${assets.head}
<script src="${toVersionedPath(SCRIPT_PATH, String(assets.files.get(SCRIPT_PATH)?.body))}" defer></script>
<noscript><link rel="stylesheet" href="${toVersionedPath(NOSCRIPT_CSS_PATH, NOSCRIPT_CSS)}"></noscript>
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
<p class="vbg-meta">Collected at <time datetime="${snapshot.collectedAt}">${snapshot.collectedAt}</time> from instance <span class="vbg-mono">${instance.id}</span>. Load the page again for a new snapshot.</p>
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

// Browser script
//
// The functions below run in the browser, not in the server. The server sends their source text as /app.js,
// so each function uses only browser APIs and the other `client` functions. TypeScript examines them with the server code.

/**
 * Starts each part of the browser script. The page works with no script: the script adds the filter while typing,
 * the mark of the section in view, the jump dialog, the copy controls, and the probe results in the page.
 *
 * @returns Nothing.
 *
 * @example
 * clientStart();
 */
function clientStart(): void {
  // Show the content when the fonts are ready. The stylesheet hides the content until then.
  Promise.all(["1em Geist", "1em 'Geist Mono'"].map((font) => document.fonts.load(font))).finally(() => (document.documentElement.dataset.fonts = "ready"));

  clientFilter();
  clientSections();
  clientNavigation();
  clientPalette();
  clientCopyControls();
  clientLongValues();
  clientProbes();
  clientKeyboard();
}

/**
 * Shows a short message at the bottom of the page, to confirm an action. A screen reader reads the message.
 *
 * @param message The message.
 * @returns Nothing.
 *
 * @example
 * clientToast("Copied the value of PATH");
 */
function clientToast(message: string): void {
  const toast = document.querySelector<HTMLElement>("[data-toast]");

  if (!toast) {
    return;
  }

  toast.textContent = message;
  toast.dataset.visible = "true";
  window.clearTimeout(Number(toast.dataset.timer));
  toast.dataset.timer = String(window.setTimeout(() => (toast.dataset.visible = "false"), 2000));
}

/**
 * Copies a text to the clipboard and confirms it. On plain HTTP the clipboard API is absent, so the function then uses a hidden text field.
 *
 * @param text The text to copy.
 * @param message The message that confirms the copy.
 * @returns A promise that resolves after the copy.
 *
 * @example
 * await clientCopy("/usr/bin", "Copied the value of PATH");
 */
async function clientCopy(text: string, message: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    clientToast(message);
  } catch {
    const field = document.createElement("textarea");

    field.value = text;
    field.setAttribute("readonly", "");
    field.style.position = "fixed";
    field.style.opacity = "0";
    document.body.append(field);
    field.select();

    const isCopied = document.execCommand("copy");

    field.remove();
    clientToast(isCopied ? message : "Cannot copy: the browser refused access to the clipboard");
  }
}

/**
 * Reads the key and the value of a row from the page.
 *
 * @param row The table row.
 * @returns The key, and the full value also when the page shows only its first lines. An empty value gives an empty text.
 *
 * @example
 * const { key, value } = clientReadRow(row); // { key: "PATH", value: "/usr/bin" }
 */
function clientReadRow(row: HTMLTableRowElement): { key: string; value: string } {
  const [keyCell, valueCell] = row.cells;
  const holder = valueCell?.querySelector("[data-value]") ?? valueCell;
  const isEmpty = valueCell?.querySelector("[data-empty]") !== null;

  return { key: keyCell?.textContent ?? "", value: isEmpty ? "" : (holder?.textContent ?? "") };
}

/**
 * Writes the view of the page to the URL, so that a copy of the URL gives the same filter and the same collapsed sections.
 * The link to the other view (redacted or not) gets the same state.
 *
 * @returns Nothing.
 *
 * @example
 * clientSyncUrl(); // The URL becomes /?q=memory&collapsed=env
 */
function clientSyncUrl(): void {
  const url = new URL(window.location.href);
  const query = document.querySelector<HTMLInputElement>("#filter")?.value.trim() ?? "";
  const sections = [...document.querySelectorAll<HTMLElement>("[data-section]")];

  // During a filter each section with a match is open, so the state from before the filter is the state to keep.
  const collapsed = sections.filter((section) => (query ? section.dataset.wasOpen === "false" : !section.querySelector("details")?.open)).map((section) => section.id);

  url.searchParams.delete("q");
  url.searchParams.delete("collapsed");

  if (query) {
    url.searchParams.set("q", query);
  }

  if (collapsed.length > 0) {
    url.searchParams.set("collapsed", collapsed.join(","));
  }

  // If the filter or a closed section hides the target of the hash, remove the hash, so that a reload does not bring the target back.
  const hashTarget = url.hash ? document.getElementById(decodeURIComponent(url.hash.slice(1))) : null;

  if (hashTarget && !clientIsShown(hashTarget)) {
    url.hash = "";
  }

  window.history.replaceState(null, "", url);

  const viewLink = document.querySelector<HTMLAnchorElement>("[data-view-link]");

  if (viewLink) {
    const other = new URL(url);

    other.hash = "";
    other.searchParams.delete("redact");

    if (!url.searchParams.has("redact")) {
      other.searchParams.set("redact", "1");
    }

    viewLink.href = other.href;
  }
}

/**
 * Makes the filter field show only the rows that have the typed text, in each section, while the reader types.
 * The match count, the count of each section, and the counts in the navigation follow the filter.
 *
 * @returns Nothing.
 *
 * @example
 * clientFilter();
 */
function clientFilter(): void {
  const input = document.querySelector<HTMLInputElement>("#filter");
  const count = document.querySelector<HTMLElement>("[data-filter-count]");
  const clear = document.querySelector<HTMLElement>('[data-action="clear-filter"]');
  const noMatch = document.querySelector<HTMLElement>("[data-no-match]");
  const sections = [...document.querySelectorAll<HTMLElement>("[data-section]")];

  if (!input || !count) {
    return;
  }

  const total = Number(count.dataset.total);

  const apply = () => {
    const query = input.value.trim().toLowerCase();
    const wasFiltering = input.dataset.filtering === "true";
    let matchCount = 0;

    sections.forEach((section) => {
      const details = section.querySelector("details");
      const rows = [...section.querySelectorAll<HTMLTableRowElement>("tr[data-row]")];
      const navLink = document.querySelector<HTMLElement>(`[data-nav="${section.id}"]`);

      // Keep the open state from before the filter, because the filter opens each section with a match.
      if (query && !wasFiltering) {
        section.dataset.wasOpen = String(details?.open ?? true);
      }

      const matches = rows.filter((row) => {
        const { key, value } = clientReadRow(row);
        const isMatch = !query || `${key}\n${value || "empty string"}`.toLowerCase().includes(query);

        row.hidden = !isMatch;

        return isMatch;
      }).length;

      matchCount += matches;
      section.hidden = Boolean(query) && matches === 0;

      if (details && query) {
        details.open = true;
      }

      if (details && !query && wasFiltering) {
        details.open = section.dataset.wasOpen !== "false";
      }

      const sectionCount = section.querySelector<HTMLElement>("[data-section-count]");

      if (sectionCount) {
        sectionCount.textContent = query ? `${matches} of ${rows.length} rows` : `${rows.length} rows`;
      }

      const navCount = navLink?.querySelector("[data-nav-count]");

      if (navLink && navCount instanceof HTMLElement) {
        // A section with no rows, such as the limit probes, shows its own count when no filter is on.
        const shown = query || rows.length > 0 ? matches : Number(navCount.dataset.total ?? 0);

        navCount.textContent = String(shown);
        navLink.dataset.empty = String(shown === 0);
      }
    });

    input.dataset.filtering = String(Boolean(query));
    count.textContent = query ? `${matchCount.toLocaleString("en-US")} of ${total.toLocaleString("en-US")}` : `${total.toLocaleString("en-US")} rows`;

    if (clear) {
      clear.hidden = !query;
    }

    if (noMatch) {
      noMatch.hidden = !query || matchCount > 0;
    }

    // The title and the summary do not show during a filter, so that the matches start near the top of the page.
    document.querySelectorAll<HTMLElement>("[data-hide-in-filter]").forEach((part) => (part.hidden = Boolean(query)));

    clientSyncUrl();
    window.dispatchEvent(new Event("scroll"));
  };

  input.dataset.filtering = String(Boolean(input.value.trim()));
  input.addEventListener("input", apply);
  input.form?.addEventListener("submit", (event) => {
    event.preventDefault();
    apply();
  });
  clear?.addEventListener("click", () => {
    input.value = "";
    apply();
    input.focus();
  });
}

/**
 * Shows a row or a section that a link points to: removes a filter that hides it, and opens its section.
 *
 * @param id The element ID of a row or a section.
 * @returns The element, or `null` if the page has no such element.
 *
 * @example
 * clientReveal("env-PATH");
 */
function clientReveal(id: string): HTMLElement | null {
  const target = document.getElementById(id);

  if (!target) {
    return null;
  }

  const isHidden = target.hidden || target.closest<HTMLElement>("[data-section]")?.hidden;

  if (isHidden) {
    document.querySelector<HTMLElement>('[data-action="clear-filter"]')?.click();
  }

  const details = target.closest("details");
  const isInClosedSection = details !== null && !details.open;

  if (isInClosedSection) {
    details.open = true;
    clientScrollWhenShown(target, 30);
  }

  return target;
}

/**
 * Reports if the filter and the collapsed sections let an element show.
 *
 * @param element A row or a section.
 * @returns `true` if the element is not behind the filter and not in a closed section.
 *
 * @example
 * clientIsShown(row); // false for a row in a collapsed section
 */
function clientIsShown(element: HTMLElement): boolean {
  const isBehindFilter = element.hidden || element.closest<HTMLElement>("[data-section]")?.hidden === true;
  const isInClosedSection = element.closest("details")?.open === false;

  return !isBehindFilter && !isInClosedSection;
}

/**
 * Scrolls to an element in a section that opened a moment ago. The browser shows the content of a section some frames
 * after the section opens, and it cannot scroll to the element before that.
 *
 * @param target The element.
 * @param frames The maximum number of frames to wait.
 * @returns Nothing.
 *
 * @example
 * clientScrollWhenShown(row, 30);
 */
function clientScrollWhenShown(target: HTMLElement, frames: number): void {
  if (target.checkVisibility() || frames === 0) {
    target.scrollIntoView();
    return;
  }

  window.requestAnimationFrame(() => clientScrollWhenShown(target, frames - 1));
}

/**
 * Moves the page to a short distance from a target with no motion, so that the smooth scroll that follows is short.
 * The browser uses more than 1 second for a smooth scroll across some thousand pixels, which is too slow for a jump.
 *
 * @param target The element that the page scrolls to next, or `null` for the top of the page.
 * @returns Nothing.
 *
 * @example
 * clientScrollNear(document.getElementById("memory"));
 */
function clientScrollNear(target: Element | null): void {
  const padding = Number.parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop);
  const distance = target ? target.getBoundingClientRect().top - padding : -window.scrollY;
  const smoothDistance = 400;

  if (Math.abs(distance) > smoothDistance) {
    window.scrollBy({ top: distance - Math.sign(distance) * smoothDistance, behavior: "instant" });
  }
}

/**
 * Goes to a row or a section: shows it, scrolls to it, and moves the keyboard focus to it.
 *
 * @param id The element ID of a row or a section.
 * @returns Nothing.
 *
 * @example
 * clientGoTo("memory-Memory-limit");
 */
function clientGoTo(id: string): void {
  const target = clientReveal(id);

  if (!target) {
    return;
  }

  clientScrollNear(target);

  if (window.location.hash === `#${id}`) {
    target.scrollIntoView();
  } else {
    window.location.hash = id;
  }

  // The focus goes to the link of the row or to the heading of the section, so that the next key acts on it.
  target.querySelector<HTMLElement>("a, summary")?.focus({ preventScroll: true });
}

/**
 * Keeps the collapsed sections in the URL, makes the control that collapses or expands all sections, and shows the target of the URL hash.
 *
 * @returns Nothing.
 *
 * @example
 * clientSections();
 */
function clientSections(): void {
  const all = [...document.querySelectorAll<HTMLDetailsElement>("[data-section] > details")];
  const toggleAll = document.querySelector<HTMLElement>('[data-action="toggle-all"]');
  const label = () => {
    if (toggleAll) {
      toggleAll.textContent = all.some((details) => details.open) ? "Collapse all" : "Expand all";
    }
  };

  all.forEach((details) =>
    details.addEventListener("toggle", () => {
      label();
      clientSyncUrl();
      window.dispatchEvent(new Event("scroll"));
    }),
  );

  toggleAll?.addEventListener("click", () => {
    const isOpen = !all.some((details) => details.open);

    all.forEach((details) => (details.open = isOpen));
  });

  const showHashTarget = () => {
    const id = decodeURIComponent(window.location.hash.slice(1));
    const element = document.getElementById(id);
    const wasShown = element !== null && clientIsShown(element);
    const target = id ? clientReveal(id) : null;

    // The browser cannot scroll to a row behind the filter or in a section that opens now, so scroll again when the row shows.
    if (target && (!wasShown || !target.checkVisibility())) {
      clientScrollWhenShown(target, 30);
    }
  };

  window.addEventListener("hashchange", showHashTarget);
  label();
  showHashTarget();
}

/**
 * Marks the section in view in the navigation while the page scrolls, and shows the control that goes back to the top.
 * If the navigation is longer than its box, the function also scrolls the navigation to the marked section.
 *
 * @returns Nothing.
 *
 * @example
 * clientNavigation();
 */
function clientNavigation(): void {
  const nav = document.querySelector<HTMLElement>("[data-nav-root]");
  const marker = document.querySelector<HTMLElement>("[data-nav-marker]");
  const top = document.querySelector<HTMLElement>("[data-top]");
  const links = [...document.querySelectorAll<HTMLAnchorElement>("[data-nav]")];
  let isQueued = false;

  if (!nav || !marker) {
    return;
  }

  const update = () => {
    isQueued = false;

    // A section is in view when its top is above the line below the sticky bar.
    const line = Number.parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) + 2;
    const shown = links.filter((link) => document.getElementById(link.dataset.nav ?? "")?.getClientRects().length);
    const passed = shown.filter((link) => (document.getElementById(link.dataset.nav ?? "")?.getBoundingClientRect().top ?? Infinity) <= line);
    const isAtEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
    const active = isAtEnd && window.scrollY > 0 ? shown.at(-1) : passed.at(-1);
    const previous = links.find((link) => link.getAttribute("aria-current") === "true");

    if (top) {
      top.dataset.visible = String(window.scrollY > window.innerHeight * 0.6);
    }

    if (previous !== active) {
      previous?.removeAttribute("aria-current");
      active?.setAttribute("aria-current", "true");
    }

    marker.style.setProperty("--sysdump-marker-opacity", active ? "1" : "0");

    if (!active) {
      return;
    }

    marker.style.setProperty("--sysdump-marker-x", `${active.offsetLeft}px`);
    marker.style.setProperty("--sysdump-marker-y", `${active.offsetTop}px`);
    marker.style.setProperty("--sysdump-marker-width", `${active.offsetWidth}px`);
    marker.style.setProperty("--sysdump-marker-height", `${active.offsetHeight}px`);

    // The navigation scrolls as a row on a narrow screen, and as a column on a screen that is not as high as the list.
    const isScrollable = nav.scrollWidth > nav.clientWidth || nav.scrollHeight > nav.clientHeight;

    if (isScrollable && previous !== active) {
      nav.scrollTo({ left: active.offsetLeft - (nav.clientWidth - active.offsetWidth) / 2, top: active.offsetTop - (nav.clientHeight - active.offsetHeight) / 2 });
    }
  };

  const queue = () => {
    if (!isQueued) {
      isQueued = true;
      window.requestAnimationFrame(update);
    }
  };

  window.addEventListener("scroll", queue, { passive: true });
  window.addEventListener("resize", queue);
  top?.addEventListener("click", () => {
    clientScrollNear(null);
    window.scrollTo({ top: 0 });
  });

  // Make the jump of each link in the page short, before the browser scrolls to the target of the link.
  document.addEventListener("click", (event) => {
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>('a[href^="#"]') : null;
    const id = link ? decodeURIComponent(link.hash.slice(1)) : "";
    const target = document.getElementById(id);

    if (id === "top" || target) {
      clientScrollNear(target);
    }
  });
  update();
}

/**
 * Makes the jump dialog: a search field that finds a section or a row by its name or its value, and goes to it.
 * With no text, the list shows the sections.
 *
 * @returns Nothing.
 *
 * @example
 * clientPalette();
 */
function clientPalette(): void {
  const dialog = document.querySelector<HTMLDialogElement>("[data-palette]");
  const list = document.querySelector<HTMLElement>("[data-palette-list]");
  const input = dialog?.querySelector<HTMLInputElement>("input");
  const opener = document.querySelector<HTMLElement>('[data-action="open-palette"]');
  const maxResults = 40;
  let selected = 0;

  if (!dialog || !list || !input) {
    return;
  }

  // Show the key of the platform: Command on a Mac, Control on the other platforms.
  if (!/Mac|iPhone|iPad/.test(navigator.platform)) {
    document.querySelectorAll("kbd").forEach((key) => (key.textContent = key.textContent?.replace("⌘", "Ctrl ") ?? ""));
  }

  const select = (index: number) => {
    const options = [...list.querySelectorAll<HTMLElement>("[role=option]")];

    selected = Math.max(0, Math.min(index, options.length - 1));
    options.forEach((option, position) => option.setAttribute("aria-selected", String(position === selected)));
    options[selected]?.scrollIntoView({ block: "nearest" });
    input.setAttribute("aria-activedescendant", options[selected]?.id ?? "");
  };

  const render = () => {
    const terms = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    const first = terms.join(" ");
    const sections = [...document.querySelectorAll<HTMLElement>("[data-section]")];

    const entries = sections.flatMap((section) => {
      const title = section.querySelector("h2")?.textContent ?? "";
      const rows = [...section.querySelectorAll<HTMLTableRowElement>("tr[data-row]")].map((row) => ({ id: row.id, title, isSection: false, ...clientReadRow(row) }));

      return [{ id: section.id, title, isSection: true, key: title, value: `${rows.length} rows` }, ...rows];
    });

    const results = entries
      .filter((entry) => (terms.length === 0 ? entry.isSection : terms.every((term) => `${entry.title} ${entry.key} ${entry.value}`.toLowerCase().includes(term))))
      .map((entry) => {
        const key = entry.key.toLowerCase();
        const rank = key === first ? 0 : key.startsWith(first) ? 1 : key.includes(first) ? 2 : 3;

        return { entry, rank: entry.isSection ? rank - 0.5 : rank };
      })
      .sort((a, b) => a.rank - b.rank)
      .slice(0, maxResults);

    list.replaceChildren(
      ...results.map(({ entry }, index) => {
        const option = document.createElement("li");
        const key = document.createElement("span");
        const meta = document.createElement("span");
        const value = document.createElement("span");

        option.id = `palette-option-${index}`;
        option.className = "vbg-custom-palette-option";
        option.setAttribute("role", "option");
        option.dataset.target = entry.id;
        key.textContent = entry.key;
        key.className = "vbg-custom-fit";
        meta.textContent = entry.isSection ? "Section" : entry.title;
        meta.className = "vbg-custom-palette-meta";
        value.textContent = entry.value.slice(0, 200);
        value.className = "vbg-custom-palette-value vbg-custom-fit";
        option.append(key, meta, value);

        return option;
      }),
    );

    if (results.length === 0) {
      const empty = document.createElement("li");

      empty.className = "vbg-custom-palette-option vbg-custom-palette-meta";
      empty.textContent = "No section and no row has this text.";
      list.append(empty);
    }

    select(0);
  };

  const go = (option: Element | null | undefined) => {
    const id = option instanceof HTMLElement ? option.dataset.target : undefined;

    if (id) {
      dialog.close();
      clientGoTo(id);
    }
  };

  opener?.addEventListener("click", () => {
    input.value = "";
    render();
    dialog.showModal();
  });
  input.addEventListener("input", render);
  input.addEventListener("keydown", (event) => {
    const step = event.key === "ArrowDown" ? 1 : event.key === "ArrowUp" ? -1 : 0;

    if (step !== 0) {
      event.preventDefault();
      select(selected + step);
    }

    if (event.key === "Enter") {
      event.preventDefault();
      go(list.querySelector('[aria-selected="true"]'));
    }
  });
  list.addEventListener("click", (event) => go(event.target instanceof Element ? event.target.closest("[role=option]") : null));

  // A click on the backdrop is a click on the dialog element itself, because the content covers the box of the dialog.
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) {
      dialog.close();
    }
  });
}

/**
 * Adds the copy controls to each row, and makes the control that copies the redacted snapshot as Markdown.
 * The controls are not in the tab order, because 2 more stops for each row make the keyboard path too long. The keys `c` and `r` copy the row in focus.
 *
 * @returns Nothing.
 *
 * @example
 * clientCopyControls();
 */
function clientCopyControls(): void {
  document.querySelectorAll<HTMLElement>("[data-actions]").forEach((cell) => {
    const buttons = [
      ["value", "Copy value", "Copy the value. With the focus in the row, press c"],
      ["row", "Copy row", "Copy the key and the value. With the focus in the row, press r"],
    ].map(([kind = "", text = "", title = ""]) => {
      const button = document.createElement("button");

      button.type = "button";
      button.className = "vbg-custom-copy vbg-custom-small-button";
      button.dataset.copy = kind;
      button.textContent = text;
      button.title = title;
      button.tabIndex = -1;

      return button;
    });

    cell.append(...buttons);
  });

  document.addEventListener("click", async (event) => {
    const element = event.target instanceof Element ? event.target : null;
    const button = element?.closest<HTMLElement>("[data-copy]");
    const row = button?.closest<HTMLTableRowElement>("tr[data-row]");

    if (button && row) {
      const { key, value } = clientReadRow(row);
      const isEnv = row.closest<HTMLElement>("[data-section]")?.dataset.rowFormat === "env";
      const isRowCopy = button.dataset.copy === "row";

      await clientCopy(isRowCopy ? `${key}${isEnv ? "=" : ": "}${value}` : value, isRowCopy ? `Copied the row ${key}` : `Copied the value of ${key}`);
      button.dataset.copied = "true";
      window.setTimeout(() => (button.dataset.copied = "false"), 1200);
    }

    const markdown = element?.closest<HTMLAnchorElement>('[data-action="copy-markdown"]');

    if (markdown) {
      event.preventDefault();

      try {
        const response = await fetch(markdown.href);
        const text = await response.text();

        if (!response.ok) {
          throw new Error(String(response.status));
        }

        await clientCopy(text, `Copied the redacted snapshot as Markdown, ${text.length.toLocaleString("en-US")} characters`);
      } catch {
        // If the request fails, open the Markdown text, so that the reader can copy it by hand.
        window.location.href = markdown.href;
      }
    }
  });
}

/**
 * Makes the control below a long value show the full value, and then the first lines again.
 *
 * @returns Nothing.
 *
 * @example
 * clientLongValues();
 */
function clientLongValues(): void {
  document.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest<HTMLElement>('[data-action="expand"]') : null;
    const value = button?.previousElementSibling;

    if (!button || !(value instanceof HTMLElement)) {
      return;
    }

    const isOpen = value.dataset.open !== "true";

    value.dataset.open = String(isOpen);
    button.setAttribute("aria-expanded", String(isOpen));
    button.textContent = isOpen ? "Show less" : (button.dataset.label ?? "Show all");
  });
}

/**
 * Runs one limit probe from the browser and measures the result.
 *
 * @param kind The probe: `sleep`, `stream`, `size`, or `ws`.
 * @param form The form of the probe, which holds the value of the request.
 * @param onProgress Gets a text while the probe runs.
 * @returns A promise of the result text. The text starts with "Pass" or "Fail", or with "Streamed" or "Buffered" for the stream probe.
 *
 * @example
 * const text = await clientRunProbe("sleep", form, (progress) => console.log(progress));
 */
async function clientRunProbe(kind: string, form: HTMLFormElement, onProgress: (text: string) => void): Promise<string> {
  const start = performance.now();
  const elapsed = () => Math.round(performance.now() - start);
  const count = (value: number) => value.toLocaleString("en-US");
  const query = new URLSearchParams();

  new FormData(form).forEach((value, name) => query.set(name, String(value)));

  if (kind === "ws") {
    return new Promise((resolve) => {
      const socket = new WebSocket(`${window.location.protocol === "https:" ? "wss" : "ws"}://${window.location.host}/ws`);
      const trips: number[] = [];
      let sentAt = 0;
      let openedAfter = 0;

      socket.addEventListener("open", () => {
        openedAfter = elapsed();
        sentAt = performance.now();
        socket.send("sysdump probe");
      });
      socket.addEventListener("message", () => {
        trips.push(performance.now() - sentAt);

        if (trips.length === 3) {
          socket.close();
          return;
        }

        sentAt = performance.now();
        socket.send("sysdump probe");
      });
      socket.addEventListener("close", (event) => {
        const fastest = Math.min(...trips);

        resolve(
          trips.length === 3
            ? `Pass: the upgrade took ${count(openedAfter)} ms, and the fastest of 3 messages came back in ${fastest.toFixed(1)} ms. The platform permits WebSocket connections to this server.`
            : `Fail after ${count(elapsed())} ms: the connection closed with code ${event.code} after ${trips.length} of 3 messages. The platform, a proxy, or the probe limit refused the upgrade.`,
        );
      });
    });
  }

  const timer = window.setInterval(() => onProgress(`Running: ${(elapsed() / 1000).toFixed(1)} s`), 200);

  try {
    const response = await fetch(`${form.action}?${query}`);

    if (response.status === 429) {
      return `Fail: the probe limit is full. Try again in ${response.headers.get("retry-after") ?? "60"} s.`;
    }

    if (!response.ok || !response.body) {
      return `Fail after ${count(elapsed())} ms: the answer has status ${response.status}. The platform stopped the request, or the value is not in the limits.`;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    const arrivals: number[] = [];
    let bytes = 0;
    let text = "";

    // Read the body chunk by chunk, to count the bytes and to record when each chunk arrives.
    for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
      arrivals.push(elapsed());
      bytes += chunk.value.length;

      if (kind !== "size") {
        text += decoder.decode(chunk.value, { stream: true });
      }
    }

    if (kind === "sleep") {
      return `Pass: the server answered after ${count(JSON.parse(text).sleptMs)} ms. The platform permits a request of this duration.`;
    }

    if (kind === "size") {
      const expected = Number(response.headers.get("content-length") ?? query.get("bytes"));

      return bytes === expected
        ? `Pass: ${count(bytes)} bytes arrived in ${count(elapsed())} ms. The platform permits a response of this size.`
        : `Fail: ${count(bytes)} of ${count(expected)} bytes arrived in ${count(elapsed())} ms.`;
    }

    const lines = text.split("\n").filter(Boolean).map((line) => JSON.parse(line));
    const sentOver = lines.at(-1)?.elapsedMs ?? 0;
    const arrivedOver = (arrivals.at(-1) ?? 0) - (arrivals[0] ?? 0);
    const isComplete = lines.length === lines[0]?.of;

    // If the chunks arrive in less than half of the time that the server used to send them, something held them back.
    const isStreamed = arrivedOver >= sentOver / 2;

    if (!isComplete) {
      return `Fail after ${count(elapsed())} ms: ${lines.length} of ${lines[0]?.of ?? "?"} chunks arrived, then the connection closed.`;
    }

    return isStreamed
      ? `Streamed: ${lines.length} chunks arrived over ${count(arrivedOver)} ms, and the server sent them over ${count(sentOver)} ms. The platform does not hold the response.`
      : `Buffered: ${lines.length} chunks arrived in ${count(arrivedOver)} ms, but the server sent them over ${count(sentOver)} ms. The platform or a proxy holds the response until the end.`;
  } catch {
    return `Fail after ${count(elapsed())} ms: the connection closed with no complete answer. The platform or a proxy stopped the request.`;
  } finally {
    window.clearInterval(timer);
  }
}

/**
 * Makes the probe controls show their result in the page. The space of each result is in the page from the start,
 * so a result that arrives later moves no content.
 *
 * @returns Nothing.
 *
 * @example
 * clientProbes();
 */
function clientProbes(): void {
  const setStatus = (status: Element | null | undefined, state: string, text: string) => {
    if (status instanceof HTMLElement) {
      status.dataset.state = state;
      status.textContent = text;
      status.title = text;
    }
  };

  // The outbound probes: one request to the server, which gives one text for each probe row of the section.
  document.querySelectorAll<HTMLAnchorElement>('[data-action="run-probe"]').forEach((link) => {
    const status = link.closest("[data-probe-panel]")?.querySelector("[data-probe-status]");
    const section = link.closest("[data-section]");

    setStatus(status, "idle", "Not run");
    link.setAttribute("role", "button");
    link.addEventListener("click", async (event) => {
      event.preventDefault();

      if (link.getAttribute("aria-disabled") === "true") {
        return;
      }

      link.setAttribute("aria-disabled", "true");
      setStatus(status, "running", "Running. Each request has a timeout of 3 s.");

      try {
        const response = await fetch(link.href);

        if (!response.ok) {
          const isLimit = response.status === 429;

          setStatus(status, "fail", isLimit ? `Fail: the probe limit is full. Try again in ${response.headers.get("retry-after") ?? "60"} s.` : `Fail: the answer has status ${response.status}.`);
          return;
        }

        const body = await response.json();

        Object.entries<string>(body.rows).forEach(([name, text]) => {
          const value = section?.querySelector<HTMLElement>(`[data-probe-value="${name}"] [data-value]`);

          if (value) {
            value.textContent = text;
            value.title = text;
            value.classList.remove("vbg-custom-empty");
          }
        });
        const time = `${new Date().toISOString().slice(11, 19)} UTC`;
        const address = body.egress?.ipv4?.ip ?? body.egress?.ipv6?.ip;
        const summaryLink = document.querySelector<HTMLElement>('[data-probe-summary="egress"] a');

        // The summary keeps one line for the egress address, so the address moves no content.
        if (summaryLink && body.egress) {
          summaryLink.textContent = address ?? "No address";
          summaryLink.parentElement?.setAttribute("title", address ?? "The outbound probe got no address");

          const detail = summaryLink.parentElement?.nextElementSibling;

          if (detail) {
            detail.textContent = `Outbound probe at ${time}`;
          }
        }

        setStatus(status, "pass", `Done at ${time}. The rows below show the result. Run the probe again for a new result.`);
      } catch {
        setStatus(status, "fail", "Fail: the server did not answer.");
      } finally {
        link.removeAttribute("aria-disabled");
      }
    });
  });

  // The limit probes: the browser measures the answer of the route.
  document.querySelectorAll<HTMLFormElement>("[data-probe-form]").forEach((form) => {
    const status = form.querySelector("[data-probe-status]");
    const button = form.querySelector<HTMLButtonElement>("button[type=submit]");

    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      if (!button || button.disabled) {
        return;
      }

      button.disabled = true;
      setStatus(status, "running", "Running");

      const text = await clientRunProbe(form.dataset.probeForm ?? "", form, (progress) => setStatus(status, "running", progress));

      setStatus(status, text.startsWith("Fail") ? "fail" : "pass", text);
      button.disabled = false;
    });
  });
}

/**
 * Adds the keyboard shortcuts: `/` for the filter, Command or Control with `k` for the jump dialog, `j` and `k` for the next and the previous section,
 * `c` and `r` to copy the row in focus, `t` for the top, and Escape to clear the filter.
 *
 * @returns Nothing.
 *
 * @example
 * clientKeyboard();
 */
function clientKeyboard(): void {
  const filter = document.querySelector<HTMLInputElement>("#filter");

  document.addEventListener("keydown", (event) => {
    const target = event.target instanceof HTMLElement ? event.target : null;
    const isDialogOpen = document.querySelector("dialog[open]") !== null;
    const isTyping = target !== null && (target.matches("input, textarea, select") || target.isContentEditable);
    const isJumpKey = (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k";

    if (isJumpKey && !isDialogOpen) {
      event.preventDefault();
      document.querySelector<HTMLElement>('[data-action="open-palette"]')?.click();
      return;
    }

    if (event.key === "Escape" && target === filter && filter) {
      document.querySelector<HTMLElement>('[data-action="clear-filter"]')?.click();
      filter.blur();
      return;
    }

    if (isDialogOpen || isTyping || event.metaKey || event.ctrlKey || event.altKey) {
      return;
    }

    if (event.key === "/") {
      event.preventDefault();
      filter?.focus();
      filter?.select();
    }

    if (event.key === "t") {
      document.querySelector<HTMLElement>("[data-top]")?.click();
    }

    if (event.key === "j" || event.key === "k") {
      const links = [...document.querySelectorAll<HTMLElement>("[data-nav]")].filter((link) => document.getElementById(link.dataset.nav ?? "")?.getClientRects().length);
      const current = links.findIndex((link) => link.getAttribute("aria-current") === "true");
      const next = links[Math.max(0, Math.min(current + (event.key === "j" ? 1 : -1), links.length - 1))];

      clientGoTo(next?.dataset.nav ?? "");
    }

    if (event.key === "c" || event.key === "r") {
      target?.closest("tr[data-row]")?.querySelector<HTMLElement>(`[data-copy="${event.key === "c" ? "value" : "row"}"]`)?.click();
    }
  });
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
  /** The name of the probe result that fills the row. The row has no data until the reader runs the probe, so the JSON and the Markdown output leave it out. */
  probe?: string;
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
  const cgroupLimit = container.find((row) => row.label === CGROUP_MEMORY_LIMIT_LABEL)?.raw;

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
    memory: getMemory({ cgroupLimit: typeof cgroupLimit === "number" ? cgroupLimit : undefined }),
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
 * durationRow("Uptime", 3725.4); // { label: "Uptime", value: "1h 2m 5s", raw: 3725.4, hint: "3,725.4 seconds" }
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

/** The options of `getMemory`. */
interface GetMemoryOptions {
  /** The memory limit of the cgroup in bytes, if the cgroup has a limit. */
  cgroupLimit?: number;
}

/**
 * Collects the memory of the host and of the process. The "Memory limit" row is the smallest limit that applies to the process,
 * so that the page gives one answer to the question "how much memory can the process use".
 *
 * @param options The memory limit of the cgroup.
 * @returns The rows of the Memory section.
 *
 * @example
 * getMemory({ cgroupLimit: 536870912 }); // The "Memory limit" row has the raw value 536870912.
 */
function getMemory({ cgroupLimit }: GetMemoryOptions): Row[] {
  const total = os.totalmem();
  const free = os.freemem();
  const usage = process.memoryUsage();
  const used = total - free;

  // Without a limit, constrainedMemory() returns 0 or a value near 2^64, so only a value below the host total is a real limit.
  const limits = [process.constrainedMemory(), cgroupLimit].filter((value): value is number => value !== undefined && value > 0 && value < total);
  const hasLimit = limits.length > 0;
  const limit = Math.min(...limits);

  return [
    bytesRow("Total", total),
    bytesRow("Free", free),
    { label: "Used", value: `${formatBytes(used)} (${((used / total) * 100).toFixed(1)}%, total minus free)`, raw: used, hint: `${formatCount(used)} bytes. The OS can release its file cache, so "Available memory" shows what the process can get` },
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

    return ["cgroup version", "cgroup path", "CPU quota", CGROUP_MEMORY_LIMIT_LABEL, "Memory in use", "Swap limit", "Process limit"].map((label) => absentRow(label, reason));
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
    cgroupBytesRow(CGROUP_MEMORY_LIMIT_LABEL, memory?.content),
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
  const user = readUserInfo();
  const noUserReason = "the user ID has no entry in the user database";
  const resources = process.resourceUsage();

  return [
    { label: "PID", value: String(process.pid), raw: process.pid },
    { label: "Parent PID", value: String(process.ppid), raw: process.ppid },
    user ? { label: "User", value: `${user.username} (uid ${user.uid}, gid ${user.gid})` } : absentRow("User", noUserReason),
    user ? { label: "Shell", value: user.shell ?? "none" } : absentRow("Shell", noUserReason),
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

/**
 * Reads the user of the process from the user database of the host.
 *
 * @returns The user, or `undefined` if the user ID has no entry. A container that runs with an arbitrary user ID, such as `docker run --user 12345`, has no entry.
 *
 * @example
 * readUserInfo()?.username; // "node"
 */
function readUserInfo() {
  try {
    return os.userInfo();
  } catch {
    return undefined;
  }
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

/**
 * Formats a duration with days, hours, minutes, and seconds. The text starts at the first unit that is not 0.
 *
 * @param seconds The duration in seconds.
 * @returns The formatted duration.
 *
 * @example
 * formatDuration(3725.4); // "1h 2m 5s"
 * formatDuration(8); // "8s"
 */
function formatDuration(seconds: number): string {
  const parts = [`${Math.floor(seconds / 86400)}d`, `${Math.floor((seconds % 86400) / 3600)}h`, `${Math.floor((seconds % 3600) / 60)}m`, `${Math.floor(seconds % 60)}s`];
  const first = parts.findIndex((part) => !part.startsWith("0"));

  return parts.slice(first === -1 ? parts.length - 1 : first).join(" ");
}
