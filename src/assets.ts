// The styles, the fonts, and the browser script of the page.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import * as client from "./client.ts";
import { STYLE_DOWNLOAD_TIMEOUT_MS } from "./config.ts";
import type { SignInStyles } from "./sign-in.ts";

/** One file that the server serves to a client with a session. */
interface Asset {
  type: string;
  body: string;
}

/** The styles and the files that the server builds one time at the start. */
interface Assets {
  /** The HTML for the `<head>` of the page: the stylesheet, the browser script, and the stylesheet for a browser with no script. */
  pageHead: string;
  /** The files of the page, by their path. */
  files: ReadonlyMap<string, Asset>;
  signIn: SignInStyles;
}

/** The styles that the server downloads at the start. */
interface DownloadedStyles {
  brandCss: string;
  /** One `@font-face` rule for each Latin Geist font, with the font as a data URL. */
  fontFaces: string[];
}

const STYLE_PATH = "/style.css";
const SCRIPT_PATH = "/app.js";
const NOSCRIPT_CSS_PATH = "/noscript.css";

const BRAND_CSS_URL = "https://vercel.com/geist/vercel-brand.css";
const FONTS_CSS_URL = "https://fonts.googleapis.com/css2?family=Geist:wght@400..600&family=Geist+Mono:wght@400..600&display=block";

// Google Fonts sends woff2 files only to a browser user agent.
const BROWSER_USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0 Safari/537.36";

// The styles of the page, of the page in a browser with no script, and of the sign-in page.
const PAGE_CSS = readStyle("page.css");
const NOSCRIPT_CSS = readStyle("noscript.css");
const SIGN_IN_CSS = readStyle("sign-in.css");

// The page links to the remote styles and fonts with these elements when the download at the start fails.
const REMOTE_LINKS = `<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="${FONTS_CSS_URL}" referrerpolicy="no-referrer">
<link rel="stylesheet" href="${BRAND_CSS_URL}">`;

/**
 * Builds the styles and the files of the page. Downloads the brand stylesheet and the Latin Geist fonts one time, and serves them from this server.
 * A same-origin stylesheet in `<head>` blocks the first paint, and the fonts are in the stylesheet, so the page shows no flash of unstyled text.
 * If the download fails, the page links to the remote files.
 *
 * @returns The `<head>` HTML of the page, the files of the page, and the styles of the sign-in page.
 *
 * @example
 * const assets = await loadAssets();
 * assets.files.get("/app.js")?.type; // "text/javascript; charset=utf-8"
 */
export async function loadAssets(): Promise<Assets> {
  // The script is the source text of each function that client.ts exports.
  // An arrow function around the text keeps the names of the functions out of the global scope of the page.
  const script = `"use strict";\n(() => {\n${Object.values(client).map(String).join("\n\n")}\n\nclientStart();\n})();\n`;
  const scriptFiles: [string, Asset][] = [
    [SCRIPT_PATH, { type: "text/javascript; charset=utf-8", body: script }],
    [NOSCRIPT_CSS_PATH, { type: "text/css; charset=utf-8", body: NOSCRIPT_CSS }],
  ];
  const scriptTags = `<script src="${toVersionedPath(SCRIPT_PATH, script)}" defer></script>
<noscript><link rel="stylesheet" href="${toVersionedPath(NOSCRIPT_CSS_PATH, NOSCRIPT_CSS)}"></noscript>`;

  const downloaded = await downloadStyles().catch((error: unknown) => {
    console.warn(`Cannot download the styles, so the page links to the remote files: ${String(error)}`);
  });

  if (!downloaded) {
    return {
      pageHead: `${REMOTE_LINKS}\n<style>\n${PAGE_CSS}\n</style>\n${scriptTags}`,
      files: new Map(scriptFiles),
      signIn: {
        head: `${REMOTE_LINKS}\n<style>${SIGN_IN_CSS}</style>`,
        csp: buildSignInCsp(`https://vercel.com https://fonts.googleapis.com ${hashStyle(SIGN_IN_CSS)}`, "https://fonts.gstatic.com"),
      },
    };
  }

  // The stylesheet holds the fonts as data URLs, so the first paint has the fonts and no text changes its size later.
  const pageCss = [...downloaded.fontFaces, downloaded.brandCss, PAGE_CSS].join("\n");

  // The sign-in page holds its styles and its font inline, so a client with no session makes no other request.
  const sansFace = downloaded.fontFaces.find((face) => face.includes("'Geist'")) ?? "";
  const signInCss = [sansFace, downloaded.brandCss, SIGN_IN_CSS].join("\n");

  return {
    pageHead: `<link rel="stylesheet" href="${toVersionedPath(STYLE_PATH, pageCss)}">\n${scriptTags}`,
    files: new Map([[STYLE_PATH, { type: "text/css; charset=utf-8", body: pageCss }], ...scriptFiles]),
    signIn: { head: `<style>${signInCss}</style>`, csp: buildSignInCsp(hashStyle(signInCss), "data:") },
  };
}

/**
 * Reads one stylesheet of the server. The stylesheets are files, so that an editor shows them as CSS.
 *
 * @param name The file name in the `src` directory.
 * @returns The CSS text.
 *
 * @example
 * const css = readStyle("page.css");
 */
function readStyle(name: string): string {
  return readFileSync(new URL(name, import.meta.url), "utf8");
}

/**
 * Downloads the brand stylesheet and the Latin Geist fonts.
 *
 * @returns The stylesheet and the font rules. The promise rejects if one download fails.
 *
 * @example
 * const { brandCss, fontFaces } = await downloadStyles();
 */
async function downloadStyles(): Promise<DownloadedStyles> {
  const [brandCss, fontsCss] = await Promise.all([
    download(BRAND_CSS_URL).then((response) => response.text()),
    download(FONTS_CSS_URL, { "user-agent": BROWSER_USER_AGENT }).then((response) => response.text()),
  ]);
  const latinFaces = [...fontsCss.matchAll(/\/\* latin \*\/\s*(@font-face\s*\{[^}]*\})/g)].map(([, face = ""]) => face);

  return { brandCss, fontFaces: await Promise.all(latinFaces.map(inlineFont)) };
}

/**
 * Downloads the font of a `@font-face` rule and puts it in the rule as a data URL.
 *
 * @param face The `@font-face` rule with the URL of a woff2 file.
 * @returns The rule with the font inline.
 *
 * @example
 * const face = await inlineFont("@font-face { font-family: 'Geist'; src: url(https://fonts.example/geist.woff2) format('woff2'); }");
 */
async function inlineFont(face: string): Promise<string> {
  const url = face.match(/url\((https:[^)]+\.woff2)\)/)?.[1];

  if (!url) {
    throw new Error("A @font-face rule has no woff2 URL");
  }

  const font = Buffer.from(await (await download(url)).arrayBuffer());

  return face.replace(url, `data:font/woff2;base64,${font.toString("base64")}`);
}

/**
 * Downloads one file, with a timeout that limits the start delay.
 *
 * @param url The URL of the file.
 * @param headers The request headers.
 * @returns The response. The promise rejects if the status is not a success status.
 *
 * @example
 * const css = await (await download("https://vercel.com/geist/vercel-brand.css")).text();
 */
async function download(url: string, headers: Record<string, string> = {}): Promise<Response> {
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(STYLE_DOWNLOAD_TIMEOUT_MS) });

  if (!response.ok) {
    throw new Error(`${url} returned ${response.status}`);
  }

  return response;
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
