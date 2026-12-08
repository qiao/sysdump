import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { request, WebSocket, type IncomingHttpHeaders, type OutgoingHttpHeaders } from "node:http";
import { connect, createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, describe, test } from "node:test";

const PASSWORD = "example-password-0001";
const OTHER_PASSWORD = "example-password-0002";

// The page shows this value only to a client with a session, so the tests use it to find a leak.
const MARKER = "marker-value-4f1c";

/** The options of `startServer`. */
interface StartServerOptions {
  args?: string[];
  env?: Record<string, string>;
}

/** A sysdump process that a test started. */
interface TestServer {
  port: number;
  child: ChildProcess;
  /** The text that the process wrote to stdout and to stderr. */
  output: { stdout: string; stderr: string };
}

/** The options of `send`. */
interface SendOptions {
  method?: string;
  path?: string;
  headers?: OutgoingHttpHeaders;
  body?: string;
}

/** The sections of the JSON output. The tests examine the type of each value, so the values have the type that `JSON.parse` gives. */
type JsonSections = Record<string, Record<string, any>>;

/** The parts of a response that the tests examine. */
interface TestResponse {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}

/**
 * Finds a TCP port that is free on the loopback interface.
 *
 * @returns The port number.
 *
 * @example
 * const port = await findFreePort();
 */
async function findFreePort(): Promise<number> {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");

  // A TCP server gives an `AddressInfo` object. A pipe server gives a string.
  const address = probe.address();
  assert.ok(address !== null && typeof address === "object");

  const { port }: AddressInfo = address;
  probe.close();
  await once(probe, "close");

  return port;
}

/**
 * Starts `server.ts` as a child process, with no password from the environment of the test run.
 *
 * @param options The arguments and the environment variables of the process.
 * @returns The process, its port, and its output. The promise resolves when the server listens or the process stops.
 *
 * @example
 * const server = await startServer({ env: { SYSDUMP_PASSWORD: "example-password-0001" } });
 */
async function startServer({ args = [], env = {} }: StartServerOptions): Promise<TestServer> {
  const port = await findFreePort();
  const { SYSDUMP_PASSWORD: _password, SYSDUMP_ALLOW_HTTP: _allowHttp, ...inherited } = process.env;

  // Send the style download of the server to a closed port, so that the tests start fast and send no request to the style hosts.
  // The server then links to the remote styles, which the tests do not load. The probes use node:https, which this setting does not change.
  const offline = { NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: "http://127.0.0.1:9" };
  const child = spawn(process.execPath, ["server.ts", ...args], { env: { ...inherited, ...offline, ...env, PORT: String(port), HOST: "127.0.0.1" } });
  const output = { stdout: "", stderr: "" };

  child.stderr.on("data", (chunk) => {
    output.stderr += String(chunk);
  });

  await new Promise<void>((resolve) => {
    child.stdout.on("data", (chunk) => {
      output.stdout += String(chunk);

      if (output.stdout.includes("listening")) {
        resolve();
      }
    });
    child.on("exit", () => resolve());
  });

  return { port, child, output };
}

/**
 * Sends one HTTP request to a test server. The request follows no redirect.
 *
 * @param server The test server.
 * @param options The method, the path, the headers, and the body.
 * @returns The status, the headers, and the body of the response.
 *
 * @example
 * const response = await send(server, { method: "POST", path: "/login", body: "password=example" });
 */
async function send(server: TestServer, { method = "GET", path = "/", headers = {}, body }: SendOptions = {}): Promise<TestResponse> {
  const outgoing = request({ host: "127.0.0.1", port: server.port, method, path, headers: { host: `localhost:${server.port}`, ...headers } });

  if (body !== undefined) {
    outgoing.setHeader("content-type", "application/x-www-form-urlencoded");

    // If a test set the body length or chunked encoding, keep the header, because the test examines that body form.
    const hasBodyLength = outgoing.hasHeader("content-length") || outgoing.hasHeader("transfer-encoding");

    if (!hasBodyLength) {
      outgoing.setHeader("content-length", Buffer.byteLength(body));
    }

    outgoing.write(body);
  }

  outgoing.end();

  const [incoming] = await once(outgoing, "response");
  const chunks: Buffer[] = await incoming.toArray();

  return { status: incoming.statusCode, headers: incoming.headers, body: Buffer.concat(chunks).toString("utf8") };
}

/**
 * Sends the exact text of one HTTP request, for a request form that the HTTP client of Node.js does not send.
 *
 * @param server The test server.
 * @param text The request text. The server closes the connection after the response if the text has `Connection: close`.
 * @returns The text of the response, with the status line first.
 *
 * @example
 * const response = await sendText(server, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
 */
async function sendText(server: TestServer, text: string): Promise<string> {
  const socket = connect(server.port, "127.0.0.1");
  const chunks: Buffer[] = await socket.end(text).toArray();

  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Starts a GET request and stops it from the client before the response ends, as a proxy does when its client goes away.
 *
 * @param server The test server.
 * @param path The path and the query.
 * @param cookie The session cookie.
 * @returns A promise that resolves after the client closed the connection.
 *
 * @example
 * await abortRequest(server, "/sleep?ms=60000", cookie);
 */
async function abortRequest(server: TestServer, path: string, cookie: string): Promise<void> {
  const socket = connect(server.port, "127.0.0.1");

  socket.write(`GET ${path} HTTP/1.1\r\nHost: localhost:${server.port}\r\nCookie: ${cookie}\r\n\r\n`);

  // Wait until the server has the request and the probe runs.
  await new Promise((resolve) => setTimeout(resolve, 100));

  socket.destroy();
}

// Example content of the Linux system files, for a container with a CPU quota, a memory limit, and a seccomp filter.
const LINUX_FILES: Record<string, string> = {
  "/etc/os-release": 'PRETTY_NAME="Example Linux 1"\nID=example\n',
  "/proc/mounts": "overlay / overlay ro,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid 0 0\n",
  "/proc/self/cgroup": "0::/app\n",
  "/sys/fs/cgroup/cgroup.controllers": "cpu memory pids\n",
  "/sys/fs/cgroup/app/cpu.max": "50000 100000\n",
  "/sys/fs/cgroup/app/memory.max": "268435456\n",
  "/sys/fs/cgroup/app/memory.current": "1048576\n",
  "/sys/fs/cgroup/app/memory.swap.max": "max\n",
  "/sys/fs/cgroup/app/pids.max": "1024\n",
  "/proc/self/status": "Name:\tnode\nSeccomp:\t2\nNoNewPrivs:\t1\nCapEff:\t0000000000000401\nCapPrm:\t0000000000000000\nCapBnd:\t000001ffffffffff\n",
  "/proc/version": "Linux version 6.1.0 (example)\n",
  "/proc/cmdline": "console=ttyS0 pci=off virtio_mmio.device=4K@0xd0001000:5\n",
  "/proc/1/comm": "init\n",
  "/.dockerenv": "",
  "/dev/nvidia0": "",
};

// The headers of a WebSocket handshake. The key is the example key of RFC 6455.
const UPGRADE_HEADERS = { connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13", "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==" };

/**
 * Sends one request and records the time of each body chunk, to see if the server streams the body.
 *
 * @param server The test server.
 * @param path The path and the query.
 * @param cookie The session cookie.
 * @returns The status, the lines of the body, and the arrival time of each chunk in milliseconds.
 *
 * @example
 * const { arrivals } = await readChunks(server, "/stream?ms=300&interval=100", cookie);
 */
async function readChunks(server: TestServer, path: string, cookie: string) {
  const outgoing = request({ host: "127.0.0.1", port: server.port, path, headers: { host: `localhost:${server.port}`, cookie } }).end();
  const [incoming] = await once(outgoing, "response");
  const arrivals: number[] = [];
  let body = "";

  incoming.on("data", (chunk: Buffer) => {
    arrivals.push(performance.now());
    body += String(chunk);
  });
  await once(incoming, "end");

  return { status: incoming.statusCode, lines: body.split("\n").filter(Boolean), arrivals };
}

/**
 * Opens a WebSocket to the `/ws` probe.
 *
 * @param server The test server.
 * @param headers The headers of the handshake, such as the session cookie.
 * @returns The socket, and a promise of the first event type: `open`, or `error` if the server refused the upgrade.
 *
 * @example
 * const { socket, opened } = openWebSocket(server, { cookie });
 * assert.equal(await opened, "open");
 */
function openWebSocket(server: TestServer, headers: Record<string, string>) {
  const socket = new WebSocket(`ws://localhost:${server.port}/ws`, { headers });
  const opened = new Promise<string>((resolve) => {
    socket.addEventListener("open", () => resolve("open"));
    socket.addEventListener("error", () => resolve("error"));
  });

  return { socket, opened };
}

/**
 * Makes a temporary directory that holds example Linux system files, for `SYSDUMP_FS_ROOT`.
 *
 * @param files The content of each file, by its absolute path on a Linux host.
 * @returns The path of the directory.
 *
 * @example
 * const root = await makeSystemRoot({ "/proc/1/comm": "init\n" });
 */
async function makeSystemRoot(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "sysdump-test-root-"));

  await Promise.all(
    Object.entries(files).map(async ([path, content]) => {
      await mkdir(dirname(join(root, path)), { recursive: true });
      await writeFile(join(root, path), content);
    }),
  );

  return root;
}

/**
 * Reads the sections of the JSON output.
 *
 * @param server The test server.
 * @param cookie The session cookie.
 * @returns The `sections` object of the JSON output.
 *
 * @example
 * const sections = await readSections(server, cookie);
 * sections.memory.total; // 17179869184
 */
async function readSections(server: TestServer, cookie: string): Promise<JsonSections> {
  return JSON.parse((await send(server, { path: "/json", headers: { cookie } })).body).sections;
}

/**
 * Signs in with the correct password and returns the cookie for the next requests.
 *
 * @param server The test server.
 * @returns The `name=value` pair of the session cookie.
 *
 * @example
 * const cookie = await openSession(server);
 * const response = await send(server, { path: "/json", headers: { cookie } });
 */
async function openSession(server: TestServer): Promise<string> {
  return readSessionCookie(await signIn(server, PASSWORD)).pair;
}

/**
 * Signs in with a password.
 *
 * @param server The test server.
 * @param password The password.
 * @param headers More request headers.
 * @returns The response of the sign-in request.
 *
 * @example
 * const response = await signIn(server, "example-password-0001");
 */
async function signIn(server: TestServer, password: string, headers: OutgoingHttpHeaders = {}): Promise<TestResponse> {
  return send(server, { method: "POST", path: "/login", headers, body: new URLSearchParams({ password }).toString() });
}

/**
 * Reads the session cookie from a sign-in response.
 *
 * @param response The response of a sign-in request.
 * @returns The `Set-Cookie` value, and the `name=value` pair for a `Cookie` request header.
 *
 * @example
 * const { pair } = readSessionCookie(await signIn(server, "example-password-0001"));
 */
function readSessionCookie(response: TestResponse) {
  const [setCookie = ""] = response.headers["set-cookie"] ?? [];
  const [pair = ""] = setCookie.split(";");

  return { setCookie, pair };
}

// The tests of this group use one server, so they share its limit of 10 sign-in attempts in each minute.
// The group uses 8 attempts. A request that the server refuses before the password check (status 403 or 413) is not an attempt.
describe("with a password in the environment", () => {
  let server: TestServer;

  before(async () => {
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD, PASSWORD_COPY: `prefix-${PASSWORD}`, SYSDUMP_TEST_MARKER: MARKER } });
  });

  after(() => server.child.kill());

  const routes: SendOptions[] = [
    { method: "GET", path: "/" },
    { method: "HEAD", path: "/" },
    { method: "GET", path: "/style.css" },
    { method: "GET", path: "/app.js" },
    { method: "GET", path: "/noscript.css" },
    { method: "GET", path: "/not-a-route" },
    { method: "GET", path: "/json" },
    { method: "GET", path: "/markdown" },
    { method: "GET", path: "/?redact=1" },
    { method: "GET", path: "/sleep?ms=1" },
    { method: "GET", path: "/stream?ms=0" },
    { method: "GET", path: "/size?bytes=1" },
    { method: "GET", path: "/network" },
    { method: "GET", path: "/clock" },
    { method: "GET", path: "/ws", headers: UPGRADE_HEADERS },
    { method: "GET", path: "/", headers: { accept: "application/json" } },
    { method: "GET", path: "/login" },
    { method: "POST", path: "/" },
    { method: "PUT", path: "/" },
    { method: "DELETE", path: "/" },
    { method: "OPTIONS", path: "/" },
  ];

  routes.forEach((route) => {
    test(`${route.method} ${route.path} with no session gives no data`, async () => {
      const response = await send(server, route);

      assert.equal(response.status, 401);
      assert.equal(response.headers["cache-control"], "no-store");
      assert.ok(!response.body.includes(MARKER));
    });
  });

  test("the sign-in page permits no script and no frame", async () => {
    const response = await send(server);
    const policy = String(response.headers["content-security-policy"]);

    assert.ok(policy.includes("default-src 'none'"));
    assert.ok(policy.includes("frame-ancestors 'none'"));
    assert.ok(!response.body.includes("<script"));
  });

  test("a wrong password gives no session", async () => {
    const response = await signIn(server, OTHER_PASSWORD);

    assert.equal(response.status, 401);
    assert.equal(response.headers["set-cookie"], undefined);
  });

  test("the correct password gives a session cookie with safe attributes", async () => {
    const response = await signIn(server, PASSWORD);
    const attributes = readSessionCookie(response).setCookie.split("; ");

    assert.equal(response.status, 303);
    assert.equal(response.headers.location, "/");
    assert.ok(attributes.includes("HttpOnly"));
    assert.ok(attributes.includes("SameSite=Strict"));
    assert.ok(attributes.includes("Path=/"));
    assert.ok(attributes.some((attribute) => attribute.startsWith("Max-Age=")));
    assert.ok(!attributes.includes("Secure"));
  });

  test("an HTTPS request gets a Secure cookie", async () => {
    const response = await signIn(server, PASSWORD, { host: "sysdump.example", "x-forwarded-proto": "https" });

    assert.equal(response.status, 303);
    assert.ok(readSessionCookie(response).setCookie.split("; ").includes("Secure"));
  });

  test("a session shows the page with no password and no session token", async () => {
    const { pair } = readSessionCookie(await signIn(server, PASSWORD));
    const response = await send(server, { headers: { cookie: pair } });
    const [, token = ""] = pair.split("=");

    assert.equal(response.status, 200);
    assert.equal(response.headers["cache-control"], "no-store");
    assert.ok(response.body.includes(MARKER));
    assert.ok(!response.body.includes(PASSWORD));
    assert.ok(token.length > 0);
    assert.ok(!response.body.includes(token));
  });

  test("a changed cookie gives no session", async () => {
    const { pair } = readSessionCookie(await signIn(server, PASSWORD));
    const [name = "", token = ""] = pair.split("=");
    const [expiresAt = "", signature = ""] = token.split(".");
    const laterExpiry = `${name}=${Number(expiresAt) + 1000}.${signature}`;
    const otherSignature = `${name}=${expiresAt}.${signature.slice(0, -2)}AA`;
    const pastExpiry = `${name}=1.${signature}`;

    const responses = await Promise.all([laterExpiry, otherSignature, pastExpiry, `${name}=`].map((cookie) => send(server, { headers: { cookie } })));

    responses.forEach((response) => assert.equal(response.status, 401));
  });

  test("plain HTTP on a host that is not localhost is refused", async () => {
    const byHost = await send(server, { headers: { host: "sysdump.example" } });
    const byProxy = await send(server, { headers: { "x-forwarded-proto": "http" } });
    const signInByHost = await signIn(server, PASSWORD, { host: "sysdump.example" });

    assert.equal(byHost.status, 403);
    assert.equal(byProxy.status, 403);
    assert.equal(signInByHost.status, 403);
    assert.equal(signInByHost.headers["set-cookie"], undefined);
  });

  // A proxy that ends TLS reports the protocol of the client. A chain of proxies gives a list, where the first item is the client.
  const forwardedProtocols = [
    { value: "https", status: 401 },
    { value: "HTTPS", status: 401 },
    { value: "https,http", status: 401 },
    { value: "https, http", status: 401 },
    { value: "http", status: 403 },
    { value: "http,https", status: 403 },
    { value: "wss", status: 403 },
  ];

  forwardedProtocols.forEach(({ value, status }) => {
    test(`x-forwarded-proto "${value}" on a host that is not localhost gives status ${status}`, async () => {
      const response = await send(server, { headers: { host: "sysdump.example", "x-forwarded-proto": value } });

      assert.equal(response.status, status);
    });
  });

  test("a sign-in form from a different site is refused", async () => {
    const response = await signIn(server, PASSWORD, { "sec-fetch-site": "cross-site" });

    assert.equal(response.status, 403);
    assert.equal(response.headers["set-cookie"], undefined);
  });

  test("a large sign-in body is refused", async () => {
    const response = await signIn(server, "a".repeat(5000));

    assert.equal(response.status, 413);
    assert.equal(response.headers["set-cookie"], undefined);
  });

  test("a chunked sign-in with the correct password gives a session", async () => {
    const response = await signIn(server, PASSWORD, { "transfer-encoding": "chunked" });

    assert.equal(response.status, 303);
    assert.ok(readSessionCookie(response).pair.length > 0);
  });

  test("a large chunked sign-in body is refused", async () => {
    const response = await signIn(server, "a".repeat(5000), { "transfer-encoding": "chunked" });

    assert.equal(response.status, 413);
    assert.equal(response.headers["set-cookie"], undefined);
  });

  test("a sign-in with no body, no Content-Length, and no chunked encoding gives no session", async () => {
    const response = await sendText(server, `POST /login HTTP/1.1\r\nHost: localhost:${server.port}\r\nConnection: close\r\n\r\n`);

    assert.ok(response.startsWith("HTTP/1.1 401 "));
    assert.ok(!response.toLowerCase().includes("set-cookie"));
  });

  test("the bytes after a false small Content-Length do not reach the password check", async () => {
    // The correct password comes after the 4096 bytes that the header declares.
    const body = `${"a".repeat(4096)}&${new URLSearchParams({ password: PASSWORD })}`;
    const response = await send(server, { method: "POST", path: "/login", headers: { "content-length": 4096, connection: "close" }, body });

    // The status is 400 or 401, because the HTTP parser can refuse the extra bytes before the password check answers.
    assert.notEqual(response.status, 303);
    assert.equal(response.headers["set-cookie"], undefined);
  });

  test("a request target that is not a correct URL gives status 400 and does not stop the server", async () => {
    const answer = await sendText(server, `GET //[ HTTP/1.1\r\nHost: localhost:${server.port}\r\nConnection: close\r\n\r\n`);
    const response = await send(server);

    assert.ok(answer.startsWith("HTTP/1.1 400 "));
    assert.equal(response.status, 401);
    assert.equal(server.child.exitCode, null);
  });

  test("a client that resets the connection after an upgrade request with no session does not stop the server", async () => {
    const socket = connect(server.port, "127.0.0.1");
    const headers = Object.entries(UPGRADE_HEADERS).map(([name, value]) => `${name}: ${value}\r\n`).join("");

    await once(socket, "connect");
    socket.write(`GET /ws HTTP/1.1\r\nHost: localhost:${server.port}\r\n${headers}\r\n`);

    // Wait until the server has the request, then reset the connection, as a client does when its process stops.
    await new Promise((resolve) => setTimeout(resolve, 50));
    socket.resetAndDestroy();
    await new Promise((resolve) => setTimeout(resolve, 100));

    const response = await send(server);

    assert.equal(response.status, 401);
    assert.equal(server.child.exitCode, null);
  });

  test("a client that stops in the middle of the body does not stop the server", async () => {
    const socket = connect(server.port, "127.0.0.1");

    await once(socket, "connect");

    // Read the response, because a socket that reads no data does not see that the server closed the connection.
    socket.resume();
    socket.end(`POST /login HTTP/1.1\r\nHost: localhost:${server.port}\r\nContent-Length: 100\r\n\r\npassword=`);
    await once(socket, "close");

    const response = await send(server);

    assert.equal(response.status, 401);
    assert.equal(server.child.exitCode, null);
  });
});

describe("the JSON output", () => {
  let server: TestServer;
  let cookie: string;

  before(async () => {
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD, PASSWORD_COPY: `prefix-${PASSWORD}`, SYSDUMP_TEST_MARKER: MARKER } });
    cookie = await openSession(server);
  });

  after(() => server.child.kill());

  test("/json gives each section as an object with machine values", async () => {
    const response = await send(server, { path: "/json", headers: { cookie, "x-test-header": MARKER } });
    const body = JSON.parse(response.body);

    assert.equal(response.status, 200);
    assert.equal(response.headers["cache-control"], "no-store");
    assert.ok(String(response.headers["content-type"]).startsWith("application/json"));
    assert.equal(body.schemaVersion, 1);
    assert.ok(!Number.isNaN(Date.parse(body.collectedAt)));
    assert.equal(body.sections.env.SYSDUMP_TEST_MARKER, MARKER);
    assert.equal(body.sections.headers["x-test-header"], MARKER);
    assert.equal(typeof body.sections.memory.total, "number");
    assert.equal(typeof body.sections.process.pid, "number");
    assert.equal(typeof body.sections.kernel.uptime, "number");
  });

  test("the keys are the same in 2 requests, so that a script can compare 2 runs", async () => {
    const [first, second] = await Promise.all([1, 2].map(() => send(server, { path: "/json", headers: { cookie } })));
    const keysOf = (response: TestResponse) => Object.entries(JSON.parse(response.body).sections).map(([id, rows]) => [id, Object.keys(Object(rows))]);

    assert.deepEqual(keysOf(first), keysOf(second));
  });

  test("an Accept header for JSON on / gives the JSON output", async () => {
    const response = await send(server, { headers: { cookie, accept: "application/json" } });

    assert.equal(response.status, 200);
    assert.ok(String(response.headers["content-type"]).startsWith("application/json"));
    assert.equal(JSON.parse(response.body).schemaVersion, 1);
  });

  test("a browser Accept header on / gives the HTML page", async () => {
    const response = await send(server, { headers: { cookie, accept: "text/html,application/xhtml+xml,application/json;q=0.9" } });

    assert.ok(String(response.headers["content-type"]).startsWith("text/html"));
  });

  test("the JSON output has no password and no session token", async () => {
    const response = await send(server, { path: "/json", headers: { cookie } });
    const [, token = ""] = cookie.split("=");

    assert.ok(token.length > 0);
    assert.ok(!response.body.includes(PASSWORD));
    assert.ok(!response.body.includes(token));
  });
});

describe("the redacted view", () => {
  // Each value is an example with the shape of a secret. The test builds the token from parts, so that the source has no text with a token format.
  const jwt = ["eyJ", "a".repeat(12), ".", "b".repeat(12), ".", "c".repeat(12)].join("");
  const secrets = {
    byName: "marker-secret-by-name",
    urlPassword: "marker-url-password",
    // A password with the character @, in 2 parts, because a redaction that stops at the first @ shows the second part.
    urlPasswordStart: "marker-password-start",
    urlPasswordEnd: "marker-password-end",
    // The value of a variable whose name has a secret word with no separator, such as PGPASSWORD.
    byJoinedName: "marker-secret-by-joined-name",
    bearer: "marker-bearer-0123456789",
    cookie: "marker-cookie-value",
    jwt,
    hex: "0123456789abcdef".repeat(2),
  };
  const plain = { env: "marker-plain-env", header: "marker-plain-header", host: "db.example" };
  const headers = { authorization: `Bearer ${secrets.bearer}`, "x-plain": plain.header };

  let server: TestServer;
  let cookie: string;

  before(async () => {
    const env = {
      SYSDUMP_PASSWORD: PASSWORD,
      EXAMPLE_API_TOKEN: secrets.byName,
      EXAMPLE_DATABASE_URL: `postgres://user:${secrets.urlPassword}@${plain.host}/app`,
      EXAMPLE_CACHE_URL: `redis://user:${secrets.urlPasswordStart}@${secrets.urlPasswordEnd}@${plain.host}/0`,
      PGPASSWORD: secrets.byJoinedName,
      EXAMPLE_SHAPES: `first ${secrets.jwt} then ${secrets.hex}`,
      EXAMPLE_PLAIN: plain.env,
      GIT_AUTHOR_NAME: plain.env,
      // The summary shows the value of this variable as the region.
      AWS_REGION: secrets.hex,
    };

    server = await startServer({ env });
    cookie = `theme=${secrets.cookie}; ${await openSession(server)}`;
  });

  after(() => server.child.kill());

  const redactedRoutes = ["/?redact=1", "/json?redact=1", "/markdown"];

  redactedRoutes.forEach((path) => {
    test(`${path} hides the secret values and keeps the other values`, async () => {
      const response = await send(server, { path, headers: { ...headers, cookie } });

      assert.equal(response.status, 200);
      assert.equal(response.headers["cache-control"], "no-store");
      Object.values(secrets).forEach((secret) => assert.ok(!response.body.includes(secret)));
      Object.values(plain).forEach((value) => assert.ok(response.body.includes(value)));
      assert.ok(response.body.includes("EXAMPLE_API_TOKEN"));
    });
  });

  test("the default view and the default JSON output show all values", async () => {
    const [page, json] = await Promise.all(["/", "/json"].map((path) => send(server, { path, headers: { ...headers, cookie } })));

    [page, json].forEach((response) => {
      [secrets.byName, secrets.urlPassword, secrets.bearer, secrets.cookie, secrets.jwt, secrets.hex].forEach((secret) => assert.ok(response.body.includes(secret)));
    });
    assert.equal(JSON.parse(json.body).redacted, false);
  });

  test("the redacted JSON output says that it is redacted and keeps the keys", async () => {
    const [full, redacted] = await Promise.all(["/json", "/json?redact=1"].map(async (path) => JSON.parse((await send(server, { path, headers: { ...headers, cookie } })).body)));

    assert.equal(redacted.redacted, true);
    assert.equal(full.summary.region, secrets.hex);
    assert.notEqual(redacted.summary.region, secrets.hex);
    assert.deepEqual(Object.keys(redacted.sections.env), Object.keys(full.sections.env));
    assert.equal(redacted.sections.env.GIT_AUTHOR_NAME, plain.env);
    assert.notEqual(redacted.sections.env.EXAMPLE_API_TOKEN, secrets.byName);
    assert.equal(typeof redacted.sections.memory.total, "number");
  });

  test("/markdown is a Markdown document with one table for each section", async () => {
    const response = await send(server, { path: "/markdown", headers: { cookie } });

    assert.ok(String(response.headers["content-type"]).startsWith("text/markdown"));
    assert.ok(response.body.startsWith("# "));
    assert.ok(response.body.includes("\n## Environment\n"));
    assert.ok(response.body.includes("|---|---|"));
  });
});

describe("the page", () => {
  let server: TestServer;
  let cookie: string;

  /**
   * Counts the rows of a page that show, and the rows that the filter hides.
   *
   * @param html The HTML of the page.
   * @returns The count of the rows that show and the count of the hidden rows.
   *
   * @example
   * countRows(page.body); // { shown: 2, hidden: 270 }
   */
  function countRows(html: string) {
    const rows = html.match(/<tr [^>]*data-row[^>]*>/g) ?? [];
    const hidden = rows.filter((row) => row.includes(" hidden")).length;

    return { shown: rows.length - hidden, hidden };
  }

  before(async () => {
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD, SYSDUMP_TEST_MARKER: MARKER } });
    cookie = await openSession(server);
  });

  after(() => server.child.kill());

  test("the page permits scripts only from the server itself", async () => {
    const response = await send(server, { headers: { cookie } });
    const policy = String(response.headers["content-security-policy"]);

    assert.equal(response.status, 200);
    assert.equal(response.headers["cache-control"], "no-store");
    assert.ok(policy.includes("script-src 'self'"));
    assert.ok(!policy.includes("unsafe-inline"));
    assert.ok(!/<script(?![^>]* src=)/.test(response.body));
  });

  test("the browser script defines each function that it calls", async () => {
    const response = await send(server, { path: "/app.js", headers: { cookie } });
    const called = new Set(response.body.match(/\bclient[A-Z]\w*(?=\()/g));
    const missing = [...called].filter((name) => !response.body.includes(`function ${name}(`));

    assert.equal(response.status, 200);
    assert.match(String(response.headers["content-type"]), /javascript/);
    assert.ok(called.size > 0);
    assert.deepEqual(missing, []);
  });

  test("the stylesheet for a browser with no script is a file of the server", async () => {
    const response = await send(server, { path: "/noscript.css", headers: { cookie } });

    assert.equal(response.status, 200);
    assert.match(String(response.headers["content-type"]), /text\/css/);
  });

  test("the page links to each section, so that the navigation works with no script", async () => {
    const response = await send(server, { headers: { cookie } });
    const targets = [...response.body.matchAll(/data-nav="([a-z]+)"/g)].map((match) => match[1]);

    assert.ok(targets.length >= 17);
    targets.forEach((id) => assert.ok(response.body.includes(`<section id="${id}"`)));
  });

  test("?q= filters the rows in the server, so that the filter works with no script", async () => {
    const [all, filtered, none] = await Promise.all(["/", "/?q=sysdump_test_marker", "/?q=no-row-has-this-text"].map((path) => send(server, { path, headers: { cookie } })));
    const rows = { all: countRows(all.body), filtered: countRows(filtered.body), none: countRows(none.body) };

    assert.equal(rows.all.hidden, 0);
    assert.equal(rows.filtered.shown, 1);
    assert.equal(rows.filtered.hidden, rows.all.shown - 1);
    assert.equal(rows.none.shown, 0);
    assert.ok(filtered.body.includes(MARKER));
  });

  test("?collapsed= closes the named sections and no other section", async () => {
    const response = await send(server, { path: "/?collapsed=env,memory", headers: { cookie } });
    const isOpen = (id: string) => new RegExp(`<section id="${id}"[^>]*>\\s*<details[^>]* open>`).test(response.body);

    assert.equal(isOpen("env"), false);
    assert.equal(isOpen("memory"), false);
    assert.equal(isOpen("headers"), true);
    assert.equal(isOpen("probes"), true);
  });

  test("a page with a filter records the collapsed sections, so that the script closes them again after the filter", async () => {
    const response = await send(server, { path: "/?q=sysdump_test_marker&collapsed=env", headers: { cookie } });
    const wasOpen = (id: string) => !new RegExp(`<section id="${id}"[^>]*data-was-open="false"`).test(response.body);

    assert.equal(wasOpen("env"), false);
    assert.equal(wasOpen("headers"), true);
  });

  test("the page states which view is on", async () => {
    const [full, redacted] = await Promise.all(["/", "/?redact=1"].map((path) => send(server, { path, headers: { cookie } })));

    assert.ok(full.body.includes('data-view="full"'));
    assert.ok(redacted.body.includes('data-view="redacted"'));
  });

  test("an Upgrade header for a different protocol gives the page", async () => {
    // `curl --http2` sends these headers with a request on plain HTTP.
    const response = await send(server, { headers: { cookie, connection: "Upgrade, HTTP2-Settings", upgrade: "h2c", "http2-settings": "AAMAAABkAAQAoAAAAAIAAAAA" } });

    assert.equal(response.status, 200);
    assert.ok(String(response.headers["content-type"]).startsWith("text/html"));
  });

  test("a filter text with HTML shows as text", async () => {
    const response = await send(server, { path: `/?q=${encodeURIComponent('"><script>alert(1)</script>')}`, headers: { cookie } });

    assert.equal(response.status, 200);
    assert.ok(!response.body.includes("<script>alert(1)"));
  });
});

describe("the instance data", () => {
  let first: TestServer;
  let second: TestServer;

  before(async () => {
    [first, second] = await Promise.all([1, 2].map(() => startServer({ env: { SYSDUMP_PASSWORD: PASSWORD } })));
  });

  after(() => [first, second].forEach((server) => server.child.kill()));

  test("the first request of an instance is a cold start, and the next request is warm", async () => {
    // The 2 servers have the same password, so the cookie of the first server is valid on the second server, as on a platform that scales out.
    const cookie = await openSession(first);
    const cold = (await readSections(second, cookie)).instance;
    const warm = (await readSections(second, cookie)).instance;

    assert.equal(cold.startType, "cold");
    assert.equal(cold.requestCount, 1);
    assert.equal(warm.startType, "warm");
    assert.equal(warm.requestCount, 2);
    assert.equal(warm.instanceId, cold.instanceId);
    assert.ok(warm.uptime >= cold.uptime);
  });

  test("2 instances have different instance IDs", async () => {
    const cookie = await openSession(first);
    const [one, two] = await Promise.all([first, second].map((server) => readSections(server, cookie)));

    assert.notEqual(one.instance.instanceId, two.instance.instanceId);
  });
});

describe("the system sections on a Linux container", () => {
  let server: TestServer;
  let root: string;
  let sections: JsonSections;

  before(async () => {
    root = await makeSystemRoot(LINUX_FILES);
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD, SYSDUMP_FS_ROOT: root } });
    sections = await readSections(server, await openSession(server));
  });

  after(async () => {
    server.child.kill();
    await rm(root, { recursive: true });
  });

  test("the container section gives the cgroup limits as numbers", () => {
    const container = sections.container;

    assert.equal(container.containerRuntime, "docker");
    assert.equal(container.cgroupVersion, 2);
    assert.equal(container.cgroupPath, "/app");
    assert.equal(container.cpuQuota, 0.5);
    assert.equal(container.cgroupMemoryLimit, 268435456);
    assert.equal(sections.memory.memoryLimit, 268435456);
    assert.equal(container.memoryInUse, 1048576);
    assert.equal(container.swapLimit, null);
    assert.equal(container.processLimit, 1024);
    assert.equal(container.hypervisorHint, "firecracker");
    assert.equal(container.pid1, "init");
  });

  test("the summary gives the limits of the container and the routes of the probes", async () => {
    const body = JSON.parse((await send(server, { path: "/json", headers: { cookie: await openSession(server) } })).body);

    assert.equal(body.summary.usableMemory, 268435456);
    assert.equal(body.summary.usableCpus, 0.5);
    assert.equal(body.summary.instanceId, body.sections.instance.instanceId);
    assert.equal(typeof body.summary.uptime, "number");
    assert.deepEqual(body.probes, { outbound: "/network", clock: "/clock" });
  });

  test("the security section decodes seccomp and the capabilities", () => {
    const security = sections.security;

    assert.equal(security.seccompMode, 2);
    assert.equal(security.noNewPrivileges, true);
    assert.deepEqual(security.effectiveCapabilities, ["CHOWN", "NET_BIND_SERVICE"]);
    assert.deepEqual(security.permittedCapabilities, []);
    assert.equal(security.boundingCapabilities.length, 41);
  });

  test("the filesystem section gives the mount mode of the root", () => {
    assert.equal(sections.filesystem.rootMount, "ro");
  });

  test("the runtime section finds the GPU device file", () => {
    assert.deepEqual(sections.runtime.gpu, ["/dev/nvidia0"]);
  });

  test("the OS section reads the release file", () => {
    assert.equal(sections.os.PRETTY_NAME, "Example Linux 1");
  });
});

describe("the system sections on a host with no Linux system files", () => {
  let server: TestServer;
  let root: string;
  let cookie: string;

  before(async () => {
    root = await makeSystemRoot({});
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD, SYSDUMP_FS_ROOT: root, PATH: `${dirname(process.execPath)}` } });
    cookie = await openSession(server);
  });

  after(async () => {
    server.child.kill();
    await rm(root, { recursive: true });
  });

  test("each value with no source is null in the JSON output", async () => {
    const { container, security, filesystem } = await readSections(server, cookie);

    ["cgroupVersion", "cpuQuota", "cgroupMemoryLimit", "hypervisorHint", "pid1"].forEach((key) => assert.equal(container[key], null));
    ["seccompMode", "effectiveCapabilities"].forEach((key) => assert.equal(security[key], null));
    assert.equal(filesystem.rootMount, null);
    assert.equal(typeof security.userId, "number");
  });

  test("the test write passes in the temporary directory and leaves no file", async () => {
    const { filesystem } = await readSections(server, cookie);
    const entry = filesystem[tmpdir()];
    const leftovers = (await readdir(tmpdir())).filter((name) => name.startsWith(".sysdump-write-test-"));

    assert.equal(entry.isWritable, true);
    assert.equal(entry.writeError, null);
    assert.equal(typeof entry.freeBytes, "number");
    assert.deepEqual(leftovers, []);
  });

  test("the binaries section finds a program in PATH and gives null for a program that PATH does not have", async () => {
    const { binaries, clock, runtime } = await readSections(server, cookie);

    assert.equal(binaries.node, process.execPath);
    assert.equal(binaries["nvidia-smi"], null);
    assert.equal(typeof clock.timeZone, "string");
    assert.equal(typeof clock.utcOffset, "number");
    assert.equal(typeof runtime.v8HeapLimit, "number");
    assert.ok(Array.isArray(runtime.execArguments));
  });
});

describe("a user ID with no entry in the user database", () => {
  let server: TestServer;
  let directory: string;

  before(async () => {
    directory = await mkdtemp(join(tmpdir(), "sysdump-test-preload-"));

    // `os.userInfo` throws in a container that runs with an arbitrary user ID, such as `docker run --user 12345`.
    // The test cannot change its user ID, so this module makes the function throw.
    const preload = join(directory, "fail-user-info.mjs");
    await writeFile(preload, 'import os from "node:os";\n\nos.userInfo = () => {\n  throw new Error("The user ID has no entry");\n};\n');

    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD, NODE_OPTIONS: `--import=${preload}` } });
  });

  after(async () => {
    server.child.kill();
    await rm(directory, { recursive: true });
  });

  test("the JSON output gives null for the user and has the other process data", async () => {
    const response = await send(server, { path: "/json", headers: { cookie: await openSession(server) } });
    const { process: processSection } = JSON.parse(response.body).sections;

    assert.equal(response.status, 200);
    assert.equal(processSection.user, null);
    assert.equal(processSection.shell, null);
    assert.equal(typeof processSection.pid, "number");
  });
});

describe("the limit probes", () => {
  let server: TestServer;
  let cookie: string;

  before(async () => {
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD } });
    cookie = await openSession(server);
  });

  after(() => server.child.kill());

  test("/sleep waits for the requested time", async () => {
    const response = await send(server, { path: "/sleep?ms=120", headers: { cookie } });
    const body = JSON.parse(response.body);

    assert.equal(response.status, 200);
    assert.equal(response.headers["cache-control"], "no-store");
    assert.equal(body.requestedMs, 120);
    assert.ok(body.sleptMs >= 100);
  });

  test("/stream sends the chunks at the interval, not all at the end", async () => {
    const { status, lines, arrivals } = await readChunks(server, "/stream?ms=300&interval=100", cookie);
    const chunks = lines.map((line) => JSON.parse(line));

    assert.equal(status, 200);
    assert.deepEqual(chunks.map((chunk) => chunk.chunk), [1, 2, 3, 4]);
    assert.ok(chunks.every((chunk) => chunk.of === 4 && typeof chunk.elapsedMs === "number"));
    assert.ok(arrivals[arrivals.length - 1] - arrivals[0] >= 200);
  });

  test("/size sends a body of the requested size", async () => {
    const response = await send(server, { path: "/size?bytes=200000", headers: { cookie } });

    assert.equal(response.status, 200);
    assert.equal(response.headers["content-length"], "200000");
    assert.equal(Buffer.byteLength(response.body), 200000);
  });

  const invalid = ["/sleep?ms=900001", "/sleep?ms=-1", "/sleep?ms=abc", "/sleep?ms=1.5", "/stream?ms=900001", "/stream?interval=99", "/stream?interval=60001", "/size?bytes=67108865", "/size?bytes=-1"];

  invalid.forEach((path) => {
    test(`${path} is refused, because the value is not in the limits`, async () => {
      const response = await send(server, { path, headers: { cookie } });
      const body = JSON.parse(response.body);

      assert.equal(response.status, 400);
      assert.equal(typeof body.max, "number");
    });
  });

  test("a client that stops in the middle of a probe releases the probe and does not stop the server", async () => {
    // 4 probes run at the same time, which is the limit, so the next probe passes only if each stopped probe released its place.
    await Promise.all(Array.from({ length: 4 }, () => abortRequest(server, "/sleep?ms=60000", cookie)));
    await Promise.all(["/stream?ms=60000&interval=100", "/size?bytes=67108864"].map((path) => abortRequest(server, path, cookie)));

    const response = await send(server, { path: "/sleep?ms=1", headers: { cookie } });

    assert.equal(response.status, 200);
    assert.equal(server.child.exitCode, null);
  });

  test("/ws sends each text message back", async () => {
    const { socket, opened } = openWebSocket(server, { cookie });
    assert.equal(await opened, "open");

    socket.send("example message");
    const [message] = await once(socket, "message");
    assert.equal(message.data, "example message");

    socket.close();
    await once(socket, "close");
  });

  test("/ws closes the connection for a message above 125 bytes", async () => {
    const { socket, opened } = openWebSocket(server, { cookie });
    assert.equal(await opened, "open");

    socket.send("a".repeat(126));
    const [close] = await once(socket, "close");
    assert.equal(close.code, 1009);
  });

  test("a /ws client that does not close its side after the close frame releases the probe", async () => {
    const headers = Object.entries({ ...UPGRADE_HEADERS, cookie }).map(([name, value]) => `${name}: ${value}\r\n`).join("");

    // 4 connections are the limit of probes at the same time. Each one sends a frame with no mask, so the server sends a close frame.
    const sockets = Array.from({ length: 4 }, () => connect(server.port, "127.0.0.1"));

    sockets.forEach((socket) => socket.write(`GET /ws HTTP/1.1\r\nHost: localhost:${server.port}\r\n${headers}\r\n`));
    await new Promise((resolve) => setTimeout(resolve, 100));
    sockets.forEach((socket) => socket.write(Buffer.from([0x81, 0x01, 0x61])));

    // The clients keep their side open. The server closes each connection 1 s after its close frame.
    await new Promise((resolve) => setTimeout(resolve, 1300));

    const response = await send(server, { path: "/sleep?ms=1", headers: { cookie } });

    sockets.forEach((socket) => socket.destroy());
    assert.equal(response.status, 200);
  });

  test("/ws refuses a client with no session and a page of a different origin", async () => {
    const withNoSession = openWebSocket(server, {});
    const fromOtherOrigin = openWebSocket(server, { cookie, origin: "https://other.example" });

    assert.equal(await withNoSession.opened, "error");
    assert.equal(await fromOtherOrigin.opened, "error");
  });
});

// These tests send real requests to the probe targets. They examine only the shape of the result, so they also pass on a host with no internet access.
describe("the outbound probes", () => {
  let server: TestServer;
  let cookie: string;

  before(async () => {
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD } });
    cookie = await openSession(server);
  });

  after(() => server.child.kill());

  test("/network gives the egress addresses, the DNS lookup, and one result for each target", async () => {
    const response = await send(server, { path: "/network", headers: { cookie } });
    const body = JSON.parse(response.body);

    assert.equal(response.status, 200);
    assert.equal(response.headers["cache-control"], "no-store");
    assert.deepEqual(Object.keys(body.egress), ["ipv4", "ipv6"]);
    assert.equal(typeof body.dns.ok, "boolean");
    assert.ok(Array.isArray(body.resolvers));
    assert.deepEqual(Object.keys(body.targets), ["cloudflareIpv4", "cloudflareIpv6", "google"]);
    Object.keys(body.targets).forEach((id) => {
      const target = body.targets[id];

      assert.equal(typeof target.ok, "boolean");
      assert.equal(typeof target.totalMs, "number");
      assert.ok(target.totalMs <= body.timeoutMs + 1000);
    });
    assert.deepEqual(Object.keys(body.rows), ["egressIpv4", "egressIpv6", "dns", "cloudflareIpv4", "cloudflareIpv6", "google"]);
  });

  test("/clock gives the skew as a number, or null with an error", async () => {
    const response = await send(server, { path: "/clock", headers: { cookie } });
    const body = JSON.parse(response.body);

    assert.equal(response.status, 200);
    assert.equal(typeof body.ok, "boolean");
    assert.equal(typeof body.skewMs, body.ok ? "number" : "object");
    assert.equal(typeof body.error, body.ok ? "object" : "string");
    assert.equal(typeof body.rows.clockSkew, "string");
  });

  test("the page and the JSON output send no outbound request", async () => {
    // The snapshot has no egress address, because only a probe route sends a request to a different host.
    const sections = await readSections(server, cookie);

    assert.equal(JSON.stringify(sections).includes("cdn-cgi"), false);
    assert.equal(sections.network.egressIpv4, undefined);
  });
});

describe("the probe limits", () => {
  let server: TestServer;
  let cookie: string;

  before(async () => {
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD } });
    cookie = await openSession(server);
  });

  after(() => server.child.kill());

  test("the server runs 4 probes at the same time and refuses the next probe", async () => {
    const running = Array.from({ length: 4 }, () => send(server, { path: "/sleep?ms=400", headers: { cookie } }));

    // Wait until the server has the 4 requests.
    await new Promise((resolve) => setTimeout(resolve, 150));

    const refused = await send(server, { path: "/sleep?ms=1", headers: { cookie } });
    const done = await Promise.all(running);
    const afterwards = await send(server, { path: "/sleep?ms=1", headers: { cookie } });

    assert.equal(refused.status, 429);
    assert.ok(Number(refused.headers["retry-after"]) > 0);
    done.forEach((response) => assert.equal(response.status, 200));
    assert.equal(afterwards.status, 200);
  });

  test("more than 30 probes in one minute are refused on each probe route", async () => {
    // The test above used 5 of the 30 probes of this minute, because a probe that the server refuses for the active limit does not count.
    // A probe in sequence releases its slot before the next probe.
    for (const _index of Array.from({ length: 25 })) {
      assert.equal((await send(server, { path: "/size?bytes=1", headers: { cookie } })).status, 200);
    }

    const refused = await Promise.all(["/size?bytes=1", "/sleep?ms=1", "/stream?ms=0", "/network", "/clock"].map((path) => send(server, { path, headers: { cookie } })));
    const socket = openWebSocket(server, { cookie });

    refused.forEach((response) => {
      assert.equal(response.status, 429);
      assert.ok(Number(response.headers["retry-after"]) > 0);
    });
    assert.equal(await socket.opened, "error");

    // The limit is for the probes only. The page and the JSON output stay available.
    assert.equal((await send(server, { path: "/json", headers: { cookie } })).status, 200);
  });
});

describe("with a password in the flag", () => {
  let server: TestServer;

  before(async () => {
    server = await startServer({ args: ["--password", PASSWORD], env: { SYSDUMP_PASSWORD: OTHER_PASSWORD, SYSDUMP_ALLOW_HTTP: "1" } });
  });

  after(() => server.child.kill());

  test("the flag wins over the environment variable", async () => {
    const withFlagPassword = await signIn(server, PASSWORD);
    const withEnvPassword = await signIn(server, OTHER_PASSWORD);

    assert.equal(withFlagPassword.status, 303);
    assert.equal(withEnvPassword.status, 401);
  });

  test("the page shows no password from the arguments or the environment", async () => {
    const { pair } = readSessionCookie(await signIn(server, PASSWORD));
    const response = await send(server, { headers: { cookie: pair } });

    assert.equal(response.status, 200);
    assert.ok(!response.body.includes(PASSWORD));
    assert.ok(!response.body.includes(OTHER_PASSWORD));
  });

  test("SYSDUMP_ALLOW_HTTP permits plain HTTP on other hosts", async () => {
    const response = await send(server, { headers: { host: "sysdump.example" } });

    assert.equal(response.status, 401);
  });
});

describe("with no password", () => {
  let server: TestServer;

  before(async () => {
    server = await startServer({});
  });

  after(() => server.child.kill());

  test("the server prints a generated password that signs in", async () => {
    const [, generated = ""] = server.output.stderr.match(/^ {2}(\S+)$/m) ?? [];

    assert.ok(generated.length >= 22);
    assert.ok(!server.output.stdout.includes(generated));
    assert.equal((await signIn(server, generated)).status, 303);
    assert.equal((await signIn(server, PASSWORD)).status, 401);
  });
});

describe("with a short password", () => {
  test("the server does not start and does not print the password", async () => {
    const short = "short-pw";
    const server = await startServer({ env: { SYSDUMP_PASSWORD: short } });

    if (server.child.exitCode === null) {
      await once(server.child, "exit");
    }

    assert.equal(server.child.exitCode, 1);
    assert.ok(!server.output.stderr.includes(short));
    assert.ok(!server.output.stdout.includes(short));
  });
});

describe("the attempt limit", () => {
  let server: TestServer;

  before(async () => {
    server = await startServer({ env: { SYSDUMP_PASSWORD: PASSWORD } });
  });

  after(() => server.child.kill());

  test("more than 10 attempts in one minute lock the sign-in, also for the correct password", async () => {
    const wrongAttempts = await Promise.all(Array.from({ length: 10 }, () => signIn(server, OTHER_PASSWORD)));
    const locked = await signIn(server, PASSWORD);

    wrongAttempts.forEach((response) => assert.equal(response.status, 401));
    assert.equal(locked.status, 429);
    assert.equal(locked.headers["set-cookie"], undefined);
    assert.ok(Number(locked.headers["retry-after"]) > 0);
  });
});
