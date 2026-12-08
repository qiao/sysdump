// sysdump: a page that shows what a cloud runtime gives to the code. This file starts the server and holds the path of each request:
// security headers, transport check, sign-in, session check, files of the page, then the route table.

import { createServer } from "node:http";

import { loadAssets } from "./src/assets.ts";
import { collectSections, countRequest, markListening } from "./src/collect.ts";
import { type Snapshot } from "./src/rows.ts";
import { HOST, PORT, SIGN_IN_PATH } from "./src/config.ts";
import { readPageView, renderPage } from "./src/html.ts";
import { toJsonSnapshot } from "./src/json.ts";
import { renderMarkdown } from "./src/markdown.ts";
import { sendClockProbe, sendNetworkProbe } from "./src/outbound.ts";
import { sendSizeProbe, sendSleepProbe, sendStreamProbe } from "./src/probes.ts";
import { isRedactedView, redactSections } from "./src/redact.ts";
import { readUrl, sendJson, sendText, type Route, type RouteContext } from "./src/respond.ts";
import { hasSafeTransport, hasSession, loadCredentials, sendSignInPage, signIn } from "./src/sign-in.ts";
import { isWebSocketPath, refuseUpgrade, upgradeToWebSocket } from "./src/websocket.ts";

/** The options of `readSnapshot`. */
interface ReadSnapshotOptions {
  isRedacted: boolean;
}

// Each response gets these headers, so that no cache keeps a response and no other site can put the page in a frame.
const SECURITY_HEADERS = {
  "cache-control": "no-store",
  "content-security-policy": "frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-robots-tag": "noindex, nofollow",
};

// The page runs only the script of this server, so that markup in a header or a variable cannot run a script.
const PAGE_CSP = "script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

// Each GET route that shows data. The server sends status 404 for a path that is not in this table.
// The WebSocket probe /ws is not in the table, because an upgrade request goes to the upgrade listener.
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

// Read the password before the style download, so that a wrong setting stops the process at once.
// The read also removes the password from the environment and the arguments, which the page shows.
const credentials = loadCredentials();

// Download the styles before the server takes requests.
const assets = await loadAssets();

// If a request has an `Upgrade` header for a path that is not the WebSocket probe, answer it as a request with no `Upgrade` header,
// because a client such as `curl --http2` sends `Upgrade: h2c` with a request for the page. Node.js 24.9 and later read this option.
const server = createServer({ shouldUpgradeCallback: isWebSocketPath }, async (request, response) => {
  const url = readUrl(request);

  // Keep the number of this request, because a request that comes during an await increases the count.
  const requestNumber = countRequest();

  Object.entries(SECURITY_HEADERS).forEach(([name, value]) => response.setHeader(name, value));

  if (!url) {
    sendText(response, 400, "Bad request");
    return;
  }

  const path = url.pathname;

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

    // A route that fails after its first write cannot get a new status, so close the connection.
    if (response.headersSent) {
      response.destroy();
      return;
    }

    sendText(response, 500, "Cannot collect the system data");
  }
});

// An upgrade request goes through the same checks as each other request: the transport, then the session.
server.on("upgrade", (request, socket) => {
  // Node.js removes its error listener from the socket before this event. Add one, because an error event with no listener,
  // such as a connection reset from the client, stops the process.
  socket.on("error", () => socket.destroy());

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
