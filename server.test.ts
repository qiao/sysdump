import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { request, type IncomingHttpHeaders, type OutgoingHttpHeaders } from "node:http";
import { createServer, type AddressInfo } from "node:net";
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
  const child = spawn(process.execPath, ["server.ts", ...args], { env: { ...inherited, ...env, PORT: String(port), HOST: "127.0.0.1" } });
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
    outgoing.setHeader("content-length", Buffer.byteLength(body));
    outgoing.write(body);
  }

  outgoing.end();

  const [incoming] = await once(outgoing, "response");
  const chunks: Buffer[] = await incoming.toArray();

  return { status: incoming.statusCode, headers: incoming.headers, body: Buffer.concat(chunks).toString("utf8") };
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
function readSessionCookie(response: TestResponse): { setCookie: string; pair: string } {
  const [setCookie = ""] = response.headers["set-cookie"] ?? [];
  const [pair = ""] = setCookie.split(";");

  return { setCookie, pair };
}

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
    { method: "GET", path: "/not-a-route" },
    { method: "GET", path: "/json" },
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

    assert.deepEqual(keysOf(first!), keysOf(second!));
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
