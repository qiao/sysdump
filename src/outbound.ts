// The outbound probes /network and /clock. No other route sends a request to a different host after the start.

import { getServers } from "node:dns";
import { lookup } from "node:dns/promises";
import { request as httpsRequest } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";

import type { ProbePanel, Row } from "./rows.ts";
import { MAX_OUTBOUND_BODY_CHARACTERS, NOT_RUN_TEXT, OUTBOUND_TIMEOUT_MS } from "./config.ts";
import { formatCount, parseFields, toErrorCode } from "./text.ts";
import { startProbe, startTimer } from "./probes.ts";
import { sendJson, type RouteContext } from "./respond.ts";

/** One HTTPS target of the outbound network probe. */
interface NetworkTarget {
  /** The key of the target in the JSON output of the probe, and the probe name of its row on the page. */
  id: string;
  /** The label of the row on the page. */
  label: string;
  url: string;
}

/**
 * The result of one timed HTTPS request. Each time is in milliseconds, and `null` if the request did not reach that step.
 * A type alias, so that it is a `JsonValue`.
 */
type TimedRequest = {
  /** `true` if a full response came, with any status code. The probe tests the network, not the answer of the target. */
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
};

/** The egress address that a Cloudflare trace response reports. */
type Egress = {
  ip: string;
  /** The Cloudflare data center that received the request, as an airport code. It is near the egress point. */
  dataCenter: string | null;
  country: string | null;
};

/** The result of the DNS lookup of the outbound network probe. */
type DnsLookup = {
  host: string;
  ok: boolean;
  addresses: string[];
  error: string | null;
  ms: number;
};

// The 2 Cloudflare URLs have IP addresses, so each one tests one IP version with no DNS lookup, and each one reports the egress address.
const CLOUDFLARE_IPV4: NetworkTarget = { id: "cloudflareIpv4", label: "1.1.1.1 over IPv4", url: "https://1.1.1.1/cdn-cgi/trace" };
const CLOUDFLARE_IPV6: NetworkTarget = { id: "cloudflareIpv6", label: "2606:4700:4700::1111 over IPv6", url: "https://[2606:4700:4700::1111]/cdn-cgi/trace" };

// The response of this URL has no body. The clock probe reads its `Date` header.
const GOOGLE: NetworkTarget = { id: "google", label: "www.google.com", url: "https://www.google.com/generate_204" };

// The targets of the outbound network probe, in the order of their rows on the page.
const NETWORK_TARGETS = [CLOUDFLARE_IPV4, CLOUDFLARE_IPV6, GOOGLE];
const DNS_PROBE_HOST = new URL(GOOGLE.url).hostname;
const CLOCK_URL = GOOGLE.url;

// The hosts of the targets, with no brackets around an IPv6 address.
const TARGET_HOSTS = NETWORK_TARGETS.map((target) => new URL(target.url).hostname.replace(/^\[|\]$/g, "")).join(", ");

/** The control of the "Outbound network" section that runs the outbound network probe. */
export const OUTBOUND_PROBE: ProbePanel = {
  route: "/network",
  action: "Run the outbound probe",
  description: `The probe sends ${NETWORK_TARGETS.length} HTTPS requests from this host to ${TARGET_HOSTS}, and 1 DNS lookup. Cloudflare reports the egress address. Each request stops after ${OUTBOUND_TIMEOUT_MS / 1000} s. The page sends no request to a different host until you run the probe.`,
};

/** The control of the "Clock" section that runs the clock probe. */
export const CLOCK_PROBE: ProbePanel = {
  route: "/clock",
  action: "Measure the clock skew",
  description: `The probe sends 1 HTTPS request from this host to ${new URL(CLOCK_URL).hostname} and compares its Date header with the clock of this host. The header has a resolution of 1 s, so the accuracy is approximately 0.5 s.`,
};

/** The row of the "Clock" section that the clock probe fills. */
export const CLOCK_SKEW_ROW: Row = { label: "Clock skew", value: NOT_RUN_TEXT, probeKey: "clockSkew" };

/**
 * Builds the rows of the "Outbound network" section: the DNS resolvers, and one row for each result of the outbound network probe.
 * A probe row has no data until the reader runs the probe, because the page sends no request to a different host by itself.
 *
 * @returns The rows. The probe name of each probe row is a key of `rows` in the JSON result of `/network`.
 *
 * @example
 * getOutbound()[1]; // { label: "Egress IPv4", value: "Not run", probeKey: "egressIpv4" }
 */
export function getOutbound(): Row[] {
  const resolvers = getServers();

  return [
    { label: "DNS resolvers", value: resolvers.join(", ") || "None", raw: resolvers },
    { label: "Egress IPv4", value: NOT_RUN_TEXT, probeKey: "egressIpv4" },
    { label: "Egress IPv6", value: NOT_RUN_TEXT, probeKey: "egressIpv6" },
    { label: `DNS lookup of ${DNS_PROBE_HOST}`, value: NOT_RUN_TEXT, probeKey: "dns" },
    ...NETWORK_TARGETS.map((target) => ({ label: target.label, value: NOT_RUN_TEXT, probeKey: target.id })),
  ];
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
export async function sendNetworkProbe({ response }: RouteContext): Promise<void> {
  if (!startProbe(response)) {
    return;
  }

  const elapsed = startTimer();
  const ranAt = new Date().toISOString();
  const [dns, ipv4, ipv6, google] = await Promise.all([timeDnsLookup(), timeRequest(CLOUDFLARE_IPV4.url), timeRequest(CLOUDFLARE_IPV6.url), timeRequest(GOOGLE.url)]);
  const egressIpv4 = parseEgress(ipv4);
  const egressIpv6 = parseEgress(ipv6);

  sendJson(response, 200, {
    ranAt,
    durationMs: elapsed(),
    timeoutMs: OUTBOUND_TIMEOUT_MS,
    resolvers: getServers(),
    egress: { ipv4: egressIpv4, ipv6: egressIpv6 },
    dns,
    targets: {
      [CLOUDFLARE_IPV4.id]: toTargetJson(CLOUDFLARE_IPV4, ipv4),
      [CLOUDFLARE_IPV6.id]: toTargetJson(CLOUDFLARE_IPV6, ipv6),
      [GOOGLE.id]: toTargetJson(GOOGLE, google),
    },
    // The page shows one line for each probe row. The keys are the probe names of the rows.
    rows: {
      egressIpv4: formatEgress(egressIpv4, ipv4),
      egressIpv6: formatEgress(egressIpv6, ipv6),
      dns: formatDnsLookup(dns),
      [CLOUDFLARE_IPV4.id]: formatTimedRequest(ipv4),
      [CLOUDFLARE_IPV6.id]: formatTimedRequest(ipv6),
      [GOOGLE.id]: formatTimedRequest(google),
    },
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
export async function sendClockProbe({ response }: RouteContext): Promise<void> {
  if (!startProbe(response)) {
    return;
  }

  const ranAt = new Date().toISOString();
  const result = await timeRequest(CLOCK_URL);
  const { receivedAt, date: remoteDate } = result;
  const remoteMs = Date.parse(remoteDate ?? "");
  const hasNoDate = !result.ok || receivedAt === null || Number.isNaN(remoteMs);

  if (hasNoDate) {
    const error = result.error ?? "no Date header";
    const text = `Fail after ${formatCount(result.totalMs)} ms: ${error}`;

    sendJson(response, 200, { ranAt, target: CLOCK_URL, ok: false, error, skewMs: null, accuracyMs: null, remoteDate, rows: { clockSkew: text } });
    return;
  }

  // The remote host wrote the header between the send of the request and the first byte, so the middle of that time is the best estimate.
  // The header drops the milliseconds, so the middle of the second is the best estimate of the remote time.
  const halfResponseMs = (result.firstByteMs ?? 0) / 2;
  const skewMs = Math.round(receivedAt - halfResponseMs - (remoteMs + 500));
  const accuracyMs = Math.round(500 + halfResponseMs);

  sendJson(response, 200, { ranAt, target: CLOCK_URL, ok: true, error: null, skewMs, accuracyMs, remoteDate, rows: { clockSkew: formatClockSkew(skewMs, accuracyMs) } });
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
  const elapsed = startTimer();
  const result: TimedRequest = { ok: false, status: null, error: null, remoteAddress: null, dnsMs: null, connectMs: null, tlsMs: null, firstByteMs: null, totalMs: 0, date: null, receivedAt: null, body: "" };

  // Each step time is the time since the start minus the times of the steps before it.
  const sinceLastStep = () => elapsed() - (result.dnsMs ?? 0) - (result.connectMs ?? 0) - (result.tlsMs ?? 0);

  return new Promise((resolve) => {
    // A new connection for each request, so that the times include the TCP and the TLS handshake.
    const outgoing = httpsRequest(url, { agent: false, signal: AbortSignal.timeout(OUTBOUND_TIMEOUT_MS), headers: { "user-agent": "sysdump" } });

    outgoing.on("socket", (socket) => {
      socket.once("lookup", () => {
        result.dnsMs = sinceLastStep();
      });
      socket.once("connect", () => {
        result.connectMs = sinceLastStep();
        result.remoteAddress = socket.remoteAddress ?? null;
      });
      socket.once("secureConnect", () => {
        result.tlsMs = sinceLastStep();
      });
    });

    outgoing.on("response", (incoming) => {
      result.receivedAt = Date.now();
      result.firstByteMs = sinceLastStep();
      result.status = incoming.statusCode ?? null;
      result.date = incoming.headers.date ?? null;

      incoming.setEncoding("utf8");
      incoming.on("data", (chunk: string) => {
        result.body = `${result.body}${chunk}`.slice(0, MAX_OUTBOUND_BODY_CHARACTERS);
      });
      incoming.on("end", () => resolve({ ...result, ok: true, totalMs: elapsed() }));

      // If the target closes the connection in the middle of the body, no end event and no error event comes. Give a result, so that the probe answers.
      // After the end event, this second call changes nothing.
      incoming.on("close", () => resolve({ ...result, error: "closed", totalMs: elapsed() }));
    });

    outgoing.on("error", (error) => {
      const isTimeout = error.name === "TimeoutError" || error.name === "AbortError";

      resolve({ ...result, error: isTimeout ? "timeout" : toErrorCode(error), totalMs: elapsed() });
    });

    outgoing.end();
  });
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
  const elapsed = startTimer();

  // A lookup has no cancel function, so the timeout wins the race and the lookup ends by itself later.
  const timeout = sleep(OUTBOUND_TIMEOUT_MS).then(() => Promise.reject(Object.assign(new Error("The DNS lookup has no answer"), { code: "timeout" })));

  try {
    const addresses = await Promise.race([lookup(DNS_PROBE_HOST, { all: true }), timeout]);

    return { host: DNS_PROBE_HOST, ok: true, addresses: addresses.map((entry) => entry.address), error: null, ms: elapsed() };
  } catch (error) {
    return { host: DNS_PROBE_HOST, ok: false, addresses: [], error: toErrorCode(error), ms: elapsed() };
  }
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
  const fields = new Map(parseFields(result.body, "="));
  const ip = fields.get("ip");

  if (!result.ok || !ip) {
    return null;
  }

  return { ip, dataCenter: fields.get("colo") ?? null, country: fields.get("loc") ?? null };
}

/**
 * Builds the JSON form of the result of one target: the URL and the times, with no response body.
 *
 * @param target The target.
 * @param result The result of the request to the target.
 * @returns The URL of the target and each field of the result that the JSON output has.
 *
 * @example
 * toTargetJson(target, await timeRequest(target.url)); // { url: "https://1.1.1.1/cdn-cgi/trace", ok: true, status: 200, ... }
 */
function toTargetJson(target: NetworkTarget, result: TimedRequest) {
  const { body: _body, date: _date, receivedAt: _receivedAt, ...timing } = result;

  return { url: target.url, ...timing };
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

/**
 * Formats the result of the DNS lookup as one line for the page.
 *
 * @param dns The result of `timeDnsLookup`.
 * @returns The line.
 *
 * @example
 * formatDnsLookup(await timeDnsLookup()); // "Pass in 12 ms: 1 addresses for www.google.com, the first is 142.250.72.196"
 */
function formatDnsLookup(dns: DnsLookup): string {
  if (!dns.ok) {
    return `Fail after ${formatCount(dns.ms)} ms: ${dns.error}`;
  }

  return `Pass in ${formatCount(dns.ms)} ms: ${dns.addresses.length} addresses for ${dns.host}, the first is ${dns.addresses[0]}`;
}

/**
 * Formats the clock skew as one line for the page.
 *
 * @param skewMs The time that the clock of this host is ahead of the remote clock, in milliseconds. A negative value is behind.
 * @param accuracyMs The accuracy of the skew in milliseconds.
 * @returns The line. A skew that is smaller than the accuracy shows as no skew.
 *
 * @example
 * formatClockSkew(1840, 520); // "1,840 ms ahead of www.google.com (accuracy 520 ms)"
 */
function formatClockSkew(skewMs: number, accuracyMs: number): string {
  const distance = `${formatCount(Math.abs(skewMs))} ms ${skewMs >= 0 ? "ahead of" : "behind"} ${new URL(CLOCK_URL).host}`;
  const isInAccuracy = Math.abs(skewMs) <= accuracyMs;

  if (isInAccuracy) {
    return `No skew found: ${distance}, which is in the accuracy of ${formatCount(accuracyMs)} ms`;
  }

  return `${distance} (accuracy ${formatCount(accuracyMs)} ms)`;
}
