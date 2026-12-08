// The data shapes of the page: a snapshot has sections, and a section has rows. Each row has the text for the page and the value for the JSON output.

import type { JsonValue } from "./respond.ts";
import { formatBytes, formatCount, formatDuration } from "./text.ts";

/** A label and value pair that the page shows as one table row. */
export interface Row {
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

/** The on-demand action of a section. The page shows its button above the rows that the probe fills. */
export interface ProbePanel {
  /** The route that runs the probe and gives the JSON result. */
  route: string;
  /** The label of the button. */
  action: string;
  /** Says what the probe sends, and to which hosts. */
  description: string;
}

/** One section of the page, and one object of the JSON output. */
export interface Section {
  /** The element ID of the section on the page, and its key in the JSON output. */
  id: string;
  title: string;
  /** The heading of the label column. */
  keyLabel: string;
  rows: Row[];
  /** `true` if each label is an identifier, such as a variable name. The page then shows the rows in the monospace font, and the JSON output keeps each label as its key. */
  mono: boolean;
  probe?: ProbePanel;
}

/** The data of the page for one request. */
export interface Snapshot {
  /** The time of the collection, in ISO 8601 form. */
  collectedAt: string;
  /** `true` if the secret values of the sections show as `[redacted]`. */
  isRedacted: boolean;
  sections: Section[];
}

/**
 * Returns the rows of a section that hold data. A probe row has no data until the reader runs the probe in the page,
 * so the JSON output and the Markdown output leave it out.
 *
 * @param section The section.
 * @returns The rows with no probe row.
 *
 * @example
 * getDataRows(clockSection).some((row) => row.label === "Clock skew"); // false
 */
export function getDataRows(section: Section): Row[] {
  return section.rows.filter((row) => row.probe === undefined);
}

/**
 * Finds the machine value of a row, if the value is a number.
 *
 * @param rows The rows of one section.
 * @param label The label of the row.
 * @returns The number, or `undefined` if the section has no such row or the row has no number, such as a limit that does not apply.
 *
 * @example
 * findNumber(containerRows, "CPU quota"); // 0.5
 */
export function findNumber(rows: Row[], label: string): number | undefined {
  const raw = rows.find((row) => row.label === label)?.raw;

  return typeof raw === "number" ? raw : undefined;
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
export function absentRow(label: string, reason: string): Row {
  return { label, value: `Not available: ${reason}`, isAbsent: true };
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
export function bytesRow(label: string, bytes: number): Row {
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
export function durationRow(label: string, seconds: number): Row {
  return { label, value: formatDuration(seconds), raw: seconds, hint: `${formatCount(seconds)} seconds` };
}
