// The rate limit of the sign-in attempts and of the probes. Each limit is in the memory of one process.

/** The count of the events in the current time window of a rate limit. */
export interface WindowCounter {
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
export function takeSlot(counter: WindowCounter, max: number, windowMs: number, now: number): boolean {
  const isNewWindow = now - counter.windowStart >= windowMs;

  if (isNewWindow) {
    counter.windowStart = now;
    counter.count = 0;
  }

  counter.count += 1;

  return counter.count <= max;
}
