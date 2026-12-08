// The Markdown output of the snapshot, for a person who pastes it into an issue or a chat.

import { INSTANCE_ID } from "./collect.ts";
import { getDataRows, type Row, type Snapshot } from "./rows.ts";
import { EMPTY_TEXT, REDACTED } from "./config.ts";

/**
 * Renders a snapshot as a Markdown document with one table for each section.
 *
 * @param snapshot The data of the page for one request. The caller asks for redacted sections.
 * @returns The Markdown text.
 *
 * @example
 * const markdown = renderMarkdown(await readSnapshot(context, { isRedacted: true }));
 */
export function renderMarkdown({ collectedAt, sections }: Snapshot): string {
  const intro = `# System dump\n\nCollected at ${collectedAt} from instance ${INSTANCE_ID}. Secret values show as ${REDACTED}.`;
  const tables = sections.map((section) => {
    const rows = getDataRows(section).map((row) => `| ${toMarkdownCode(row.label)} | ${toMarkdownValue(row)} |`);

    return [`## ${section.title}`, "", `| ${section.keyLabel} | Value |`, "|---|---|", ...rows].join("\n");
  });

  return `${[intro, ...tables].join("\n\n")}\n`;
}

/**
 * Formats the value of a row for a Markdown table cell.
 *
 * @param row The row.
 * @returns The value as a code span. An empty value and the reason for an absent value are sentences, not data, so they are plain text.
 *
 * @example
 * toMarkdownValue({ label: "PATH", value: "/usr/bin" }); // "`/usr/bin`"
 */
function toMarkdownValue(row: Row): string {
  if (!row.value) {
    return EMPTY_TEXT;
  }

  if (row.isAbsent) {
    return row.value;
  }

  return toMarkdownCode(row.value);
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
