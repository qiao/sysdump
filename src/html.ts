// The HTML page: the top bar, the navigation, the summary, one table for each section, and the limit probes.

import { INSTANCE_ID } from "./collect.ts";
import { EMPTY_TEXT, MAX_ACTIVE_PROBES, MAX_PROBES, MAX_SIZE_BYTES, MAX_SLEEP_MS, MAX_STREAM_MS, MAX_WEBSOCKET_MESSAGES, MAX_WEBSOCKET_MS, NOT_RUN_TEXT, OUTBOUND_TIMEOUT_MS, REDACTED, WEBSOCKET_PATH } from "./config.ts";
import { isRedactedView } from "./redact.ts";
import type { Row, Section, Snapshot } from "./rows.ts";
import { buildSummary, type SummaryItem } from "./summary.ts";
import { escapeHtml, formatBytes, formatCount, toUniqueNames } from "./text.ts";

/** The state of the page that the URL holds, so that a link gives the same view to a second reader. */
interface PageView {
  /** `true` if the secret values show as `[redacted]`. */
  isRedacted: boolean;
  /** The filter text. The page shows only the rows that have this text. */
  query: string;
  /** The IDs of the sections that are collapsed. */
  collapsed: ReadonlySet<string>;
}

/** A number field of a limit probe form. */
interface NumberField {
  id: string;
  /** The name of the query parameter. */
  name: string;
  label: string;
  unit: string;
  max: number;
  /** The value of the field when the page loads. */
  value: number;
}

/** One limit probe of the page. Each probe tests one limit of the platform with a real request to this server. */
interface LimitProbe {
  /** The name of the probe. The browser script reads it to select the measurement. */
  kind: string;
  /** The route of the probe. The form sends its fields to this route. */
  route: string;
  /** `true` if the probe runs only in the browser script. Each other probe also works with no script: the browser then opens the result of the route. */
  isScriptOnly?: boolean;
  title: string;
  /** The HTML that says what the probe does, with its maximum. */
  description: string;
  /** The HTML of each field of the form. */
  fields: string[];
}

/** The options of `renderSection`. */
interface RenderSectionOptions {
  /** For each row, `true` if the row matches the filter. */
  matches: boolean[];
  /** `true` if the URL names the section as collapsed. */
  isCollapsed: boolean;
  hasQuery: boolean;
}

/** The options of `renderLimitProbes`. */
interface RenderLimitProbesOptions {
  /** `true` if the URL names the section as collapsed. */
  isCollapsed: boolean;
  /** `true` if a filter is on. The section has no rows, so it does not show with a filter. */
  isHidden: boolean;
}

// The page shows the first lines of a longer value, with a control that shows the full value.
const LONG_VALUE_CHARACTERS = 320;

const PROBES_SECTION_ID = "probes";

const LIMIT_PROBES: LimitProbe[] = [
  {
    kind: "sleep",
    route: "/sleep",
    title: "Maximum request duration",
    description: `The server waits, then answers. If the platform stops the request first, the result shows after how long. Maximum ${formatCount(MAX_SLEEP_MS)} ms (${MAX_SLEEP_MS / 60_000} minutes).`,
    fields: [renderNumberField({ id: "probe-sleep-ms", name: "ms", label: "Wait", unit: "ms", max: MAX_SLEEP_MS, value: 10_000 })],
  },
  {
    kind: "stream",
    route: "/stream",
    title: "Streaming",
    description: `The server sends one chunk every 500 ms. The result shows if the chunks arrive one at a time or all at the end. Maximum ${formatCount(MAX_STREAM_MS)} ms (${MAX_STREAM_MS / 60_000} minutes).`,
    fields: [`<input type="hidden" name="interval" value="500">`, renderNumberField({ id: "probe-stream-ms", name: "ms", label: "Duration", unit: "ms", max: MAX_STREAM_MS, value: 5000 })],
  },
  {
    kind: "size",
    route: "/size",
    title: "Maximum response size",
    description: `The server sends a body of the requested size. The result shows how many bytes arrive. Maximum ${formatCount(MAX_SIZE_BYTES)} bytes (${formatBytes(MAX_SIZE_BYTES)}).`,
    fields: [renderNumberField({ id: "probe-size-bytes", name: "bytes", label: "Size", unit: "bytes", max: MAX_SIZE_BYTES, value: 5_000_000 })],
  },
  {
    kind: "ws",
    route: WEBSOCKET_PATH,
    isScriptOnly: true,
    title: "WebSocket upgrade",
    description: `The page opens a WebSocket to <span class="vbg-mono">${WEBSOCKET_PATH}</span> and sends 3 messages, which the server sends back. The connection closes after ${MAX_WEBSOCKET_MS / 1000} s or ${MAX_WEBSOCKET_MESSAGES} messages.`,
    fields: [],
  },
];

/**
 * Reads the view of the page from the query of the URL.
 *
 * @param url The request URL.
 * @returns The view.
 *
 * @example
 * readPageView(new URL("http://localhost/?redact=1&q=memory&collapsed=env,headers"));
 */
export function readPageView(url: URL): PageView {
  const collapsed = (url.searchParams.get("collapsed") ?? "").split(",").filter(Boolean);

  return { isRedacted: isRedactedView(url), query: (url.searchParams.get("q") ?? "").trim(), collapsed: new Set(collapsed) };
}

/**
 * Renders the full HTML page. Every value goes through `escapeHtml`, because headers and environment values can hold markup.
 *
 * @param snapshot The data of the page for one request.
 * @param view The view from the URL.
 * @param head The HTML for the `<head>` element: the styles and the browser script.
 * @returns The HTML document.
 *
 * @example
 * response.end(renderPage(snapshot, readPageView(url), assets.pageHead));
 */
export function renderPage({ collectedAt, sections }: Snapshot, view: PageView, head: string): string {
  const query = view.query.toLowerCase();
  const hasQuery = Boolean(query);

  // Each section with the filter result of its rows: `true` for a row that matches the filter. With no filter, each row matches.
  const filtered = sections.map((section) => ({ section, matches: section.rows.map((row) => !hasQuery || toSearchText(row).includes(query)) }));
  const rowCount = sections.reduce((sum, section) => sum + section.rows.length, 0);
  const matchCount = filtered.reduce((sum, { matches }) => sum + matches.filter(Boolean).length, 0);
  const countText = hasQuery ? `${formatCount(matchCount)} of ${formatCount(rowCount)}` : `${formatCount(rowCount)} rows`;

  const navItems = filtered.map(({ section, matches }) => {
    const count = matches.filter(Boolean).length;

    return `<li><a href="#${section.id}" data-nav="${section.id}" data-empty="${count === 0}"><span>${section.title}</span><span class="vbg-custom-nav-count" data-nav-count>${count}</span></a></li>`;
  });
  // The probes are not rows, so the filter shows no probe.
  const probesNav = `<li><a href="#${PROBES_SECTION_ID}" data-nav="${PROBES_SECTION_ID}" data-empty="${hasQuery}"><span>Limit probes</span><span class="vbg-custom-nav-count" data-nav-count data-total="${LIMIT_PROBES.length}">${hasQuery ? 0 : LIMIT_PROBES.length}</span></a></li>`;

  const summary = buildSummary(sections).map(renderSummaryItem);

  const viewState = view.isRedacted
    ? `<strong>Redacted view.</strong> Secret values show as ${REDACTED}. IP addresses, hostnames, and paths still show, so read the text before you share it.`
    : `<strong>All values show.</strong> The page hides only its own password and session cookie. Use the redacted view to share the page.`;
  const otherView = { ...view, isRedacted: !view.isRedacted };

  // The filter form keeps the other parts of the view when a browser with no script sends it.
  const redactInput = view.isRedacted ? `<input type="hidden" name="redact" value="1">` : "";
  const collapsedInput = view.collapsed.size > 0 ? `<input type="hidden" name="collapsed" value="${escapeHtml([...view.collapsed].join(","))}">` : "";

  return `<!doctype html>
<html lang="en" class="vbg-custom-page">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>System dump</title>
${head}
</head>
<body class="vbg-report">
<a class="vbg-skip-link" href="#main">Skip to content</a>
<header class="vbg-custom-bar">
<a class="vbg-custom-brand vbg-mono" href="#top">sysdump</a>
<form class="vbg-custom-filter" role="search" method="get" action="/">
${redactInput}${collapsedInput}
<label class="vbg-visually-hidden" for="filter">Filter rows in all sections</label>
<input id="filter" name="q" type="search" value="${escapeHtml(view.query)}" placeholder="Filter rows" autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="filter-count" aria-keyshortcuts="/">
<div class="vbg-custom-filter-meta">
<p id="filter-count" role="status" data-filter-count data-total="${rowCount}">${countText}</p>
<button type="button" class="vbg-custom-filter-clear vbg-custom-small-button" data-variant="tertiary" data-action="clear-filter" data-needs-script${hasQuery ? "" : " hidden"}>Clear</button>
<kbd class="vbg-custom-key-hint" title="Press / to go to the filter">/</kbd>
</div>
</form>
<span class="vbg-custom-bar-spacer"></span>
<button type="button" class="vbg-custom-jump" data-action="open-palette" data-needs-script aria-haspopup="dialog" aria-keyshortcuts="Meta+K Control+K">Jump to <kbd class="vbg-custom-key-hint">⌘K</kbd></button>
</header>
<div class="vbg-custom-layout">
<nav class="vbg-custom-nav" aria-label="Sections" data-nav-root>
<ol>
<li class="vbg-custom-nav-marker" aria-hidden="true" data-nav-marker></li>
${navItems.join("\n")}
${probesNav}
</ol>
<div class="vbg-custom-nav-help" data-needs-script>
<p>Keyboard</p>
<dl>
<dt><kbd>/</kbd></dt><dd>Filter rows</dd>
<dt><kbd>⌘K</kbd></dt><dd>Jump to a row</dd>
<dt><kbd>j</kbd> <kbd>k</kbd></dt><dd>Next, previous section</dd>
<dt><kbd>c</kbd> <kbd>r</kbd></dt><dd>Copy value, copy row</dd>
<dt><kbd>t</kbd></dt><dd>Back to top</dd>
</dl>
</div>
</nav>
<main id="main" class="vbg-custom-main">
<section class="vbg-custom-opening" aria-labelledby="title">
<div class="vbg-custom-opening-head" data-hide-in-filter${hasQuery ? " hidden" : ""}>
<h1 id="title" class="vbg-title">System dump</h1>
<p class="vbg-meta">Collected at <time datetime="${collectedAt}">${collectedAt}</time> from instance <span class="vbg-mono">${INSTANCE_ID}</span>. Load the page again for a new snapshot.</p>
</div>
<div class="vbg-custom-view" data-view="${view.isRedacted ? "redacted" : "full"}">
<p class="vbg-custom-view-state">${viewState}</p>
<div class="vbg-custom-view-actions">
<a class="vbg-button" href="${escapeHtml(toViewHref(otherView))}" data-view-link>${view.isRedacted ? "Show all values" : "Show the redacted view"}</a>
<a class="vbg-button" href="/markdown" data-action="copy-markdown" title="Copies the redacted snapshot as Markdown tables">Copy as Markdown (redacted)</a>
<a class="vbg-button" href="${view.isRedacted ? "/json?redact=1" : "/json"}">Open as JSON</a>
<button type="button" data-action="toggle-all" data-needs-script>Collapse all</button>
</div>
</div>
<dl class="vbg-custom-summary" aria-label="Summary" data-hide-in-filter${hasQuery ? " hidden" : ""}>
${summary.join("\n")}
</dl>
</section>
${filtered.map(({ section, matches }) => renderSection(section, { matches, isCollapsed: view.collapsed.has(section.id), hasQuery })).join("\n")}
${renderLimitProbes({ isCollapsed: view.collapsed.has(PROBES_SECTION_ID), isHidden: hasQuery })}
<p class="vbg-custom-no-match" data-no-match${hasQuery && matchCount === 0 ? "" : " hidden"}>No row matches the filter. Clear the filter to see all ${formatCount(rowCount)} rows.</p>
</main>
</div>
<dialog class="vbg-custom-palette" data-palette aria-label="Jump to a section or a row">
<div class="vbg-custom-palette-field">
<label class="vbg-visually-hidden" for="palette-input">Find a section or a row</label>
<input id="palette-input" type="text" placeholder="Find a section or a row" autocomplete="off" autocapitalize="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="palette-list" aria-autocomplete="list">
</div>
<ul id="palette-list" class="vbg-custom-palette-list" role="listbox" aria-label="Results" data-palette-list></ul>
<p class="vbg-custom-palette-foot"><span><kbd>↑</kbd> <kbd>↓</kbd> Move</span><span><kbd>Enter</kbd> Go to the row</span><span><kbd>Esc</kbd> Close</span></p>
</dialog>
<button type="button" class="vbg-custom-top" data-action="top" data-top data-needs-script aria-label="Back to top" aria-keyshortcuts="t"><span aria-hidden="true">↑</span><span class="vbg-custom-top-text">Back to top</span></button>
<p class="vbg-custom-toast" role="status" aria-live="polite" data-toast></p>
</body>
</html>
`;
}

/**
 * Builds the URL of the page for a view. The browser script builds the same URL when the reader changes the filter or collapses a section.
 *
 * @param view The view.
 * @returns The path of the page with the query of the view.
 *
 * @example
 * toViewHref({ isRedacted: true, query: "", collapsed: new Set() }); // "/?redact=1"
 */
function toViewHref(view: PageView): string {
  const query = new URLSearchParams();

  if (view.isRedacted) {
    query.set("redact", "1");
  }

  if (view.query) {
    query.set("q", view.query);
  }

  if (view.collapsed.size > 0) {
    query.set("collapsed", [...view.collapsed].join(","));
  }

  return query.size > 0 ? `/?${query}` : "/";
}

/**
 * Returns the text of a row that the filter examines. The browser script examines the same text, which it reads from the page.
 *
 * @param row The row.
 * @returns The label and the shown value in small letters.
 *
 * @example
 * toSearchText({ label: "PATH", value: "/usr/bin" }); // "path\n/usr/bin"
 */
function toSearchText(row: Row): string {
  return `${row.label}\n${row.value || EMPTY_TEXT}`.toLowerCase();
}

/**
 * Renders one item of the summary. The value links to the row with the full value.
 *
 * @param item The item.
 * @returns The HTML of the item.
 *
 * @example
 * renderSummaryItem({ label: "Node.js", value: "24.14.0", detail: "linux arm64", facts: { node: "24.14.0" }, href: "#runtime-Node.js-version" });
 */
function renderSummaryItem(item: SummaryItem): string {
  // An item that a probe fills keeps one line for its detail, so the result of the probe moves no content.
  const probeAttribute = item.probe ? ` data-probe-summary="${item.probe}"` : "";
  const detailClass = item.probe ? "vbg-custom-summary-detail vbg-custom-fit" : "vbg-custom-summary-detail";

  return `<div class="vbg-custom-summary-item">
<dt>${escapeHtml(item.label)}</dt>
<dd class="vbg-custom-summary-value vbg-custom-fit" title="${escapeHtml(item.value)}"${probeAttribute}><a href="${escapeHtml(item.href)}">${escapeHtml(item.value)}</a></dd>
<dd class="${detailClass}">${escapeHtml(item.detail)}</dd>
</div>`;
}

/**
 * Renders one section: a heading that collapses the section, the probe panel if the section has one, and the table of the rows.
 *
 * @param section The section.
 * @param options The filter result of each row, and the open state.
 * @returns The HTML of the section.
 *
 * @example
 * renderSection(section, { matches: section.rows.map(() => true), isCollapsed: false, hasQuery: false });
 */
function renderSection({ id, title, keyLabel, rows, mono, probe }: Section, { matches, isCollapsed, hasQuery }: RenderSectionOptions): string {
  // A filter opens each section, so that each match shows. The browser script reads the collapsed state from the section,
  // to keep the state in the URL and to close the section again after the filter.
  const isOpen = hasQuery || !isCollapsed;
  const collapsedState = isCollapsed ? ` data-was-open="false"` : "";
  const valueClass = mono ? "vbg-custom-value vbg-mono" : "vbg-custom-value";
  const keyClass = mono ? "vbg-custom-key vbg-mono" : "vbg-custom-key";
  const rowIds = toRowIds(id, rows);
  const matchCount = matches.filter(Boolean).length;
  const countText = hasQuery ? `${matchCount} of ${rows.length} rows` : `${rows.length} rows`;

  const body = rows
    .map((row, index) => {
      const rowId = rowIds[index] ?? "";
      const hidden = matches[index] ? "" : " hidden";
      const probeValue = row.probe ? ` data-probe-value="${row.probe}"` : "";

      return `<tr id="${rowId}" class="vbg-custom-row" data-row${hidden}><th scope="row" class="${keyClass}"><a href="#${rowId}" class="vbg-custom-anchor">${escapeHtml(row.label)}</a></th><td class="${valueClass}"${probeValue}>${renderValue(row)}</td><td class="vbg-custom-actions" data-actions></td></tr>`;
    })
    .join("\n");

  const panel = probe
    ? `<div class="vbg-custom-probe" data-probe-panel>
<p class="vbg-helper">${escapeHtml(probe.description)}</p>
<div class="vbg-custom-probe-controls">
<a class="vbg-button" href="${probe.route}" data-action="run-probe" data-timeout-seconds="${OUTBOUND_TIMEOUT_MS / 1000}">${escapeHtml(probe.action)}</a>
</div>
<p class="vbg-custom-probe-status" role="status" data-probe-status>Not run. With no script, the button opens the JSON result.</p>
</div>`
    : "";

  return `<section id="${id}" class="vbg-section vbg-custom-section" aria-labelledby="${id}-title" data-section data-row-format="${id === "env" ? "env" : "text"}"${collapsedState}${hasQuery && matchCount === 0 ? " hidden" : ""}>
<details class="vbg-custom-details"${isOpen ? " open" : ""}>
<summary>
<h2 id="${id}-title" class="vbg-heading-24">${title}</h2>
<span class="vbg-custom-section-count" data-section-count data-total="${rows.length}">${countText}</span>
<a href="#${id}" class="vbg-custom-permalink" aria-label="Link to the ${title} section">#</a>
</summary>
<div class="vbg-custom-section-body">
${panel}
<div class="vbg-table-wrap">
<table class="vbg-custom-table">
<caption class="vbg-visually-hidden">${title}, ${rows.length} rows</caption>
<colgroup><col class="vbg-custom-key-col"><col class="vbg-custom-value-col"><col></colgroup>
<thead class="vbg-visually-hidden"><tr><th scope="col">${keyLabel}</th><th scope="col">Value</th><th scope="col">Copy</th></tr></thead>
<tbody>
${body}
</tbody>
</table>
</div>
</div>
</details>
</section>`;
}

/**
 * Renders the value of a row. Text that is not data gets the secondary style, a value with an exact form shows it for the pointer,
 * a long value shows its first lines, and a probe value stays on one line.
 *
 * @param row The row.
 * @returns The HTML of the value.
 *
 * @example
 * renderValue({ label: "Total", value: "16.00 GiB", hint: "17,179,869,184 bytes" }); // '<span title="17,179,869,184 bytes">16.00 GiB</span>'
 */
function renderValue(row: Row): string {
  if (row.probe) {
    return `<div class="vbg-custom-reserved vbg-custom-empty" data-value>${escapeHtml(row.value)}</div>`;
  }

  if (!row.value) {
    return `<span class="vbg-custom-empty" data-empty>${EMPTY_TEXT}</span>`;
  }

  if (row.isAbsent) {
    return `<span class="vbg-custom-empty">${escapeHtml(row.value)}</span>`;
  }

  if (row.hint) {
    return `<span title="${escapeHtml(row.hint)}">${escapeHtml(row.value)}</span>`;
  }

  if (row.value.length > LONG_VALUE_CHARACTERS) {
    return `<div class="vbg-custom-clamp" data-value>${escapeHtml(row.value)}</div><button type="button" class="vbg-custom-more vbg-custom-small-button" data-action="expand" data-needs-script aria-expanded="false" data-label="Show all ${formatCount(row.value.length)} characters">Show all ${formatCount(row.value.length)} characters</button>`;
  }

  return escapeHtml(row.value);
}

/**
 * Renders the section of the limit probes.
 *
 * @param options The open state of the section.
 * @returns The HTML of the section.
 *
 * @example
 * renderLimitProbes({ isCollapsed: false, isHidden: false });
 */
function renderLimitProbes({ isCollapsed, isHidden }: RenderLimitProbesOptions): string {
  const collapsedState = isCollapsed ? ` data-was-open="false"` : "";
  const id = PROBES_SECTION_ID;

  return `<section id="${id}" class="vbg-section vbg-custom-section" aria-labelledby="${id}-title" data-section${collapsedState}${isHidden ? " hidden" : ""}>
<details class="vbg-custom-details"${isCollapsed ? "" : " open"}>
<summary>
<h2 id="${id}-title" class="vbg-heading-24">Limit probes</h2>
<span class="vbg-custom-section-count">${LIMIT_PROBES.length} probes</span>
<a href="#${id}" class="vbg-custom-permalink" aria-label="Link to the Limit probes section">#</a>
</summary>
<div class="vbg-custom-section-body">
<p class="vbg-helper">Each probe tests one limit of the platform with a real request to this server. One instance accepts ${MAX_PROBES} probes in each minute and runs ${MAX_ACTIVE_PROBES} probes at the same time.</p>
<div class="vbg-custom-probes">
${LIMIT_PROBES.map(renderLimitProbe).join("\n")}
</div>
</div>
</details>
</section>`;
}

/**
 * Renders the form of one limit probe. The status line is in the form from the start, so a result that arrives later moves no content.
 *
 * @param probe The limit probe.
 * @returns The HTML of the form.
 *
 * @example
 * renderLimitProbe(LIMIT_PROBES[0]); // '<form class="vbg-custom-probe" method="get" action="/sleep" data-probe-form="sleep">...'
 */
function renderLimitProbe(probe: LimitProbe): string {
  const scriptOnly = probe.isScriptOnly ? " data-needs-script" : "";

  return `<form class="vbg-custom-probe" method="get" action="${probe.route}" data-probe-form="${probe.kind}"${scriptOnly}>
<div class="vbg-custom-probe-text">
<h3 class="vbg-heading-16">${probe.title}</h3>
<p class="vbg-helper">${probe.description}</p>
</div>
<div class="vbg-custom-probe-controls">
${[...probe.fields, `<button type="submit">Run</button>`].join("\n")}
</div>
<p class="vbg-custom-probe-status" role="status" data-probe-status>${NOT_RUN_TEXT}</p>
</form>`;
}

/**
 * Renders a number field with its unit.
 *
 * @param field The ID, the query parameter name, the label, the unit, the maximum, and the start value of the field.
 * @returns The HTML of the field.
 *
 * @example
 * renderNumberField({ id: "probe-sleep-ms", name: "ms", label: "Wait", unit: "ms", max: 900_000, value: 10_000 });
 */
function renderNumberField({ id, name, label, unit, max, value }: NumberField): string {
  return `<div class="vbg-field"><label class="vbg-label" for="${id}">${label}</label><div class="vbg-unit-field"><input id="${id}" name="${name}" type="number" inputmode="numeric" required min="0" max="${max}" step="1" value="${value}"><span class="vbg-unit-suffix">${unit}</span></div></div>`;
}

/**
 * Builds one unique, URL-safe element ID for each row, such as `env-PATH` or `headers-user-agent`.
 *
 * @param sectionId The ID of the section.
 * @param rows The rows of the section.
 * @returns The IDs, in the order of the rows. A label that repeats in the section gets a numeric suffix.
 *
 * @example
 * toRowIds("env", [{ label: "PATH", value: "/usr/bin" }]); // ["env-PATH"]
 */
function toRowIds(sectionId: string, rows: Row[]): string[] {
  return toUniqueNames(rows.map((row) => `${sectionId}-${row.label.replace(/[^A-Za-z0-9_.-]+/g, "-").replace(/^-+|-+$/g, "")}`));
}
