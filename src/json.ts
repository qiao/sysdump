// The JSON output of the snapshot, for a script that reads one value or compares 2 runtimes.

import { getDataRows, type Row, type Section, type Snapshot } from "./collect.ts";
import { CLOCK_PROBE, OUTBOUND_PROBE } from "./outbound.ts";
import type { JsonValue } from "./respond.ts";
import { buildSummary } from "./summary.ts";
import { toUniqueNames } from "./text.ts";

/**
 * The JSON form of the snapshot. Each section is an object, so that `jq` and `diff` can address one value by its key.
 * A type alias, so that it is a `JsonValue`.
 */
export type JsonSnapshot = {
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
};

// Increase this number when a key of the JSON output gets a new name or a new meaning.
const JSON_SCHEMA_VERSION = 1;

/**
 * Converts a snapshot to the JSON form.
 *
 * @param snapshot The data of the page for one request.
 * @returns The JSON snapshot.
 *
 * @example
 * const body = toJsonSnapshot(snapshot);
 * body.sections.memory.total; // 17179869184
 */
export function toJsonSnapshot({ collectedAt, isRedacted, sections }: Snapshot): JsonSnapshot {
  return {
    schemaVersion: JSON_SCHEMA_VERSION,
    collectedAt,
    redacted: isRedacted,
    summary: Object.fromEntries(buildSummary(sections).flatMap((item) => Object.entries(item.facts))),
    probes: { outbound: OUTBOUND_PROBE.route, clock: CLOCK_PROBE.route },
    sections: Object.fromEntries(sections.map((section) => [section.id, toJsonSection(section)])),
  };
}

/**
 * Converts the data rows of a section to one object with a unique key for each row.
 * A section of identifiers, such as the environment, keeps each label as its key. Each other section gets camel case keys.
 *
 * @param section The section.
 * @returns The object, with the keys in the order of the rows.
 *
 * @example
 * toJsonSection({ id: "memory", title: "Memory", keyLabel: "Measure", mono: false, rows: [{ label: "Process RSS", value: "1 MiB", raw: 1048576 }] }); // { processRss: 1048576 }
 */
function toJsonSection(section: Section): Record<string, JsonValue> {
  const rows = getDataRows(section);
  const keys = toUniqueNames(rows.map((row) => row.key ?? (section.mono ? row.label : toCamelCase(row.label))));

  return Object.fromEntries(rows.map((row, index) => [keys[index], toJsonValue(row)]));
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
