// The limit probes /sleep, /stream, and /size, and the limit that all probes share.

import type { ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setTimeout as sleep } from "node:timers/promises";

import { MAX_ACTIVE_PROBES, MAX_PROBES, MAX_SIZE_BYTES, MAX_SLEEP_MS, MAX_STREAM_INTERVAL_MS, MAX_STREAM_MS, MIN_STREAM_INTERVAL_MS, PROBE_WINDOW_MS } from "./config.ts";
import { takeSlot } from "./rate-limit.ts";
import { sendJson, type RouteContext } from "./respond.ts";

/** The limits of an integer query parameter. */
interface IntegerParameter {
  name: string;
  fallback: number;
  min: number;
  max: number;
}

// The size probe sends this buffer of zero bytes again and again.
const FILLER = Buffer.alloc(64 * 1024);

// The count of the probes in the current window, and the count of the probes that run now.
const probes = { count: 0, windowStart: 0, active: 0 };

/**
 * Counts one probe against the rate limit and against the limit of probes at the same time.
 * If a limit is full, the function sends status 429. The probe releases its place when the response closes.
 *
 * @param response The response of the probe request.
 * @returns `true` if the probe can run.
 *
 * @example
 * if (!startProbe(response)) {
 *   return;
 * }
 */
export function startProbe(response: ServerResponse): boolean {
  const retryAfterSeconds = takeProbeSlot();

  if (retryAfterSeconds !== undefined) {
    response.setHeader("retry-after", retryAfterSeconds);
    sendJson(response, 429, { error: "rate_limited", retryAfterSeconds, maxProbesPerMinute: MAX_PROBES, maxActiveProbes: MAX_ACTIVE_PROBES });
    return false;
  }

  response.once("close", endProbe);

  return true;
}

/**
 * Takes one place in the probe limits. The caller must call `endProbe` when the probe ends.
 *
 * @returns `undefined` if the probe can run, or the seconds to wait before the next attempt.
 *
 * @example
 * const retryAfterSeconds = takeProbeSlot(); // undefined
 */
export function takeProbeSlot(): number | undefined {
  const now = Date.now();

  // A probe that the server refuses here does not count against the rate limit.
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
 * Releases the place of a probe that ended.
 *
 * @returns Nothing.
 *
 * @example
 * socket.once("close", endProbe);
 */
export function endProbe(): void {
  probes.active -= 1;
}

/**
 * Starts a timer.
 *
 * @returns A function that gives the time since the start in milliseconds, as an integer.
 *
 * @example
 * const elapsed = startTimer();
 * await timeRequest(url);
 * elapsed(); // 48
 */
export function startTimer(): () => number {
  const start = performance.now();

  return () => Math.round(performance.now() - start);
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
export async function sendSleepProbe(context: RouteContext): Promise<void> {
  const requestedMs = readIntegerParameter(context, { name: "ms", fallback: 1000, min: 0, max: MAX_SLEEP_MS });

  if (requestedMs === undefined) {
    return;
  }

  if (!startProbe(context.response)) {
    return;
  }

  const elapsed = startTimer();
  const isComplete = await waitFor(requestedMs, context.response);

  if (isComplete) {
    sendJson(context.response, 200, { requestedMs, sleptMs: elapsed(), maxMs: MAX_SLEEP_MS });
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
export async function sendStreamProbe(context: RouteContext): Promise<void> {
  const durationMs = readIntegerParameter(context, { name: "ms", fallback: 5000, min: 0, max: MAX_STREAM_MS });

  if (durationMs === undefined) {
    return;
  }

  const intervalMs = readIntegerParameter(context, { name: "interval", fallback: 500, min: MIN_STREAM_INTERVAL_MS, max: MAX_STREAM_INTERVAL_MS });

  if (intervalMs === undefined) {
    return;
  }

  if (!startProbe(context.response)) {
    return;
  }

  const { response } = context;
  const chunkCount = Math.floor(durationMs / intervalMs) + 1;
  const elapsed = startTimer();

  response.writeHead(200, { "content-type": "text/plain; charset=utf-8" });

  // Write one chunk, then wait, so that the writes are in sequence. Stop when the client closes the connection.
  for (let chunk = 1; chunk <= chunkCount; chunk += 1) {
    response.write(`${JSON.stringify({ chunk, of: chunkCount, elapsedMs: elapsed() })}\n`);

    const isLast = chunk === chunkCount;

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
export async function sendSizeProbe(context: RouteContext): Promise<void> {
  const bytes = readIntegerParameter(context, { name: "bytes", fallback: 1024 * 1024, min: 0, max: MAX_SIZE_BYTES });

  if (bytes === undefined) {
    return;
  }

  if (!startProbe(context.response)) {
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
    sendJson(response, 400, { error: "invalid_parameter", parameter: name, min, max });
    return undefined;
  }

  return value;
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
