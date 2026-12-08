// The browser script of the page.
//
// The functions in this file run in the browser, not in the server. The server sends the source text of each exported function
// as /app.js, so each function uses only browser APIs and the other functions of this file. TypeScript examines them with the server code.
// The page works with no script. The script adds the filter while typing, the mark of the section in view, the jump dialog,
// the copy controls, and the probe results in the page.

/** The row counts of one section, for `clientShowSectionCounts`. The browser gets no types, so this interface is not a part of /app.js. */
interface SectionCounts {
  hasFilter: boolean;
  matchCount: number;
  rowCount: number;
}

/**
 * Starts each part of the browser script.
 *
 * @returns Nothing.
 *
 * @example
 * clientStart();
 */
export function clientStart(): void {
  // Show the content when the fonts are ready. The stylesheet hides the content until then.
  Promise.all(["1em Geist", "1em 'Geist Mono'"].map((font) => document.fonts.load(font))).finally(() => (document.documentElement.dataset.fonts = "ready"));

  clientFilter();
  clientSections();
  clientNavigation();
  clientPalette();
  clientCopyControls();
  clientLongValues();
  clientProbePanels();
  clientLimitProbes();
  clientKeyboard();
}

/**
 * Shows a short message at the bottom of the page, to confirm an action. A screen reader reads the message.
 *
 * @param message The message.
 * @returns Nothing.
 *
 * @example
 * clientToast("Copied the value of PATH");
 */
export function clientToast(message: string): void {
  const toast = document.querySelector<HTMLElement>("[data-toast]");

  if (!toast) {
    return;
  }

  toast.textContent = message;
  toast.dataset.visible = "true";
  window.clearTimeout(Number(toast.dataset.timer));
  toast.dataset.timer = String(window.setTimeout(() => (toast.dataset.visible = "false"), 2000));
}

/**
 * Copies a text to the clipboard and confirms it. On plain HTTP the clipboard API is absent, so the function then uses a hidden text field.
 *
 * @param text The text to copy.
 * @param message The message that confirms the copy.
 * @returns A promise that resolves after the copy.
 *
 * @example
 * await clientCopy("/usr/bin", "Copied the value of PATH");
 */
export async function clientCopy(text: string, message: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    clientToast(message);
  } catch {
    const field = document.createElement("textarea");

    field.value = text;
    field.setAttribute("readonly", "");
    field.style.position = "fixed";
    field.style.opacity = "0";
    document.body.append(field);
    field.select();

    const isCopied = document.execCommand("copy");

    field.remove();
    clientToast(isCopied ? message : "Cannot copy: the browser refused access to the clipboard");
  }
}

/**
 * Formats a number with a comma between each group of 3 digits.
 *
 * @param value The number.
 * @returns The formatted number.
 *
 * @example
 * clientCount(5000000); // "5,000,000"
 */
export function clientCount(value: number): string {
  return value.toLocaleString("en-US");
}

/**
 * Reads the key and the value of a row from the page.
 *
 * @param row The table row.
 * @returns The key, the value, and the text that the page shows for the value. The value is the full value also when the page shows only its first lines.
 * An empty value gives an empty `value`, and the text that the page shows in its place as `text`.
 *
 * @example
 * const { key, value } = clientReadRow(row); // { key: "PATH", value: "/usr/bin", text: "/usr/bin" }
 */
export function clientReadRow(row: HTMLTableRowElement) {
  const [keyCell, valueCell] = row.cells;
  const holder = valueCell?.querySelector("[data-value]") ?? valueCell;
  const text = holder?.textContent ?? "";
  const isEmpty = valueCell?.querySelector("[data-empty]") !== null;

  return { key: keyCell?.textContent ?? "", value: isEmpty ? "" : text, text };
}

/**
 * Reports if the filter hides an element.
 *
 * @param element A row or a section.
 * @returns `true` if the filter hides the element or its section.
 *
 * @example
 * clientIsBehindFilter(row); // true for a row that does not match the filter
 */
export function clientIsBehindFilter(element: HTMLElement): boolean {
  return element.hidden || element.closest<HTMLElement>("[data-section]")?.hidden === true;
}

/**
 * Reports if the filter and the collapsed sections let an element show.
 *
 * @param element A row or a section.
 * @returns `true` if the element is not behind the filter and not in a closed section.
 *
 * @example
 * clientIsShown(row); // false for a row in a collapsed section
 */
export function clientIsShown(element: HTMLElement): boolean {
  const isInClosedSection = element.closest("details")?.open === false;

  return !clientIsBehindFilter(element) && !isInClosedSection;
}

/**
 * Writes the view of the page to the URL, so that a copy of the URL gives the same filter and the same collapsed sections.
 * The link to the other view (redacted or not) gets the same state.
 *
 * @returns Nothing.
 *
 * @example
 * clientSyncUrl(); // The URL becomes /?q=memory&collapsed=env
 */
export function clientSyncUrl(): void {
  const url = new URL(window.location.href);
  const query = document.querySelector<HTMLInputElement>("#filter")?.value.trim() ?? "";
  const sections = [...document.querySelectorAll<HTMLElement>("[data-section]")];

  // During a filter each section with a match is open, so the state from before the filter is the state to keep.
  const collapsed = sections.filter((section) => (query ? section.dataset.wasOpen === "false" : !section.querySelector("details")?.open)).map((section) => section.id);

  url.searchParams.delete("q");
  url.searchParams.delete("collapsed");

  if (query) {
    url.searchParams.set("q", query);
  }

  if (collapsed.length > 0) {
    url.searchParams.set("collapsed", collapsed.join(","));
  }

  // If the filter or a closed section hides the target of the hash, remove the hash, so that a reload does not bring the target back.
  const hashTarget = url.hash ? document.getElementById(decodeURIComponent(url.hash.slice(1))) : null;

  if (hashTarget && !clientIsShown(hashTarget)) {
    url.hash = "";
  }

  window.history.replaceState(null, "", url);

  const viewLink = document.querySelector<HTMLAnchorElement>("[data-view-link]");

  if (!viewLink) {
    return;
  }

  const other = new URL(url);

  other.hash = "";
  other.searchParams.delete("redact");

  if (!url.searchParams.has("redact")) {
    other.searchParams.set("redact", "1");
  }

  viewLink.href = other.href;
}

/**
 * Makes the filter field show only the rows that have the typed text, in each section, while the reader types.
 * The match count, the count of each section, and the counts in the navigation follow the filter.
 *
 * @returns Nothing.
 *
 * @example
 * clientFilter();
 */
export function clientFilter(): void {
  const input = document.querySelector<HTMLInputElement>("#filter");
  const count = document.querySelector<HTMLElement>("[data-filter-count]");
  const clear = document.querySelector<HTMLElement>('[data-action="clear-filter"]');
  const noMatch = document.querySelector<HTMLElement>("[data-no-match]");
  const sections = [...document.querySelectorAll<HTMLElement>("[data-section]")];

  if (!input || !count) {
    return;
  }

  const total = Number(count.dataset.total);

  const apply = () => {
    const query = input.value.trim().toLowerCase();
    const wasFiltering = input.dataset.filtering === "true";
    const matchCount = sections.reduce((sum, section) => sum + clientFilterSection(section, query, wasFiltering), 0);

    input.dataset.filtering = String(Boolean(query));
    count.textContent = query ? `${clientCount(matchCount)} of ${clientCount(total)}` : `${clientCount(total)} rows`;

    if (clear) {
      clear.hidden = !query;
    }

    if (noMatch) {
      noMatch.hidden = !query || matchCount > 0;
    }

    // The title and the summary do not show during a filter, so that the matches start near the top of the page.
    document.querySelectorAll<HTMLElement>("[data-hide-in-filter]").forEach((part) => (part.hidden = Boolean(query)));

    clientSyncUrl();
    clientLayoutChanged();
  };

  input.dataset.filtering = String(Boolean(input.value.trim()));
  input.addEventListener("input", apply);
  input.form?.addEventListener("submit", (event) => {
    event.preventDefault();
    apply();
  });
  clear?.addEventListener("click", () => {
    input.value = "";
    apply();
    input.focus();
  });
}

/**
 * Applies the filter to one section: shows the rows that match, opens the section, and updates its counts.
 *
 * @param section The section.
 * @param query The filter text in small letters. An empty text shows each row.
 * @param wasFiltering `true` if a filter was on before this change.
 * @returns The count of the rows that match.
 *
 * @example
 * const matchCount = clientFilterSection(section, "memory", false);
 */
export function clientFilterSection(section: HTMLElement, query: string, wasFiltering: boolean): number {
  const details = section.querySelector("details");
  const rows = [...section.querySelectorAll<HTMLTableRowElement>("tr[data-row]")];

  // Keep the open state from before the filter, because the filter opens each section with a match.
  if (query && !wasFiltering) {
    section.dataset.wasOpen = String(details?.open ?? true);
  }

  rows.forEach((row) => {
    const { key, text } = clientReadRow(row);

    row.hidden = !clientMatchesFilter(key, text, query);
  });

  const matchCount = rows.filter((row) => !row.hidden).length;

  section.hidden = Boolean(query) && matchCount === 0;

  if (details && query) {
    details.open = true;
  }

  if (details && !query && wasFiltering) {
    details.open = section.dataset.wasOpen !== "false";
  }

  clientShowSectionCounts(section, { hasFilter: Boolean(query), matchCount, rowCount: rows.length });

  return matchCount;
}

/**
 * Examines if a row matches the filter. The server uses this same function for the first page, so the filter gives the same rows with and without the script.
 *
 * @param key The key of the row.
 * @param text The text that the page shows for the value of the row.
 * @param query The filter text in small letters. An empty text matches each row.
 * @returns `true` if the key or the text has the filter text.
 *
 * @example
 * clientMatchesFilter("PATH", "/usr/bin", "path"); // true
 */
export function clientMatchesFilter(key: string, text: string, query: string): boolean {
  return !query || `${key}\n${text}`.toLowerCase().includes(query);
}

/**
 * Shows the row count of a section in its heading and in the navigation.
 *
 * @param section The section.
 * @param counts `hasFilter` is `true` if a filter is on, `matchCount` is the count of the rows that match, and `rowCount` is the count of all rows.
 * @returns Nothing.
 *
 * @example
 * clientShowSectionCounts(section, { hasFilter: true, matchCount: 2, rowCount: 18 }); // The heading shows "2 of 18 rows".
 */
export function clientShowSectionCounts(section: HTMLElement, { hasFilter, matchCount, rowCount }: SectionCounts): void {
  const sectionCount = section.querySelector<HTMLElement>("[data-section-count]");
  const navLink = document.querySelector<HTMLElement>(`[data-nav="${section.id}"]`);
  const navCount = navLink?.querySelector<HTMLElement>("[data-nav-count]");

  if (sectionCount) {
    sectionCount.textContent = hasFilter ? `${matchCount} of ${rowCount} rows` : `${rowCount} rows`;
  }

  if (!navLink || !navCount) {
    return;
  }

  // If a section has no rows and no filter is on, show the count from the page, because the limit probes are not rows.
  const showsOwnCount = !hasFilter && rowCount === 0;
  const shown = showsOwnCount ? Number(navCount.dataset.total ?? 0) : matchCount;

  navCount.textContent = String(shown);
  navLink.dataset.empty = String(shown === 0);
}

/**
 * Tells the navigation that the sections moved with no scroll, after a filter change or after a section opens or closes.
 * The navigation finds the section in view again on each scroll event, so this function sends one.
 *
 * @returns Nothing.
 *
 * @example
 * clientLayoutChanged();
 */
export function clientLayoutChanged(): void {
  window.dispatchEvent(new Event("scroll"));
}

/**
 * Shows a row or a section that a link points to: removes a filter that hides it, and opens its section.
 *
 * @param id The element ID of a row or a section.
 * @returns The element, or `null` if the page has no such element.
 *
 * @example
 * clientReveal("env-PATH");
 */
export function clientReveal(id: string): HTMLElement | null {
  const target = document.getElementById(id);

  if (!target) {
    return null;
  }

  if (clientIsBehindFilter(target)) {
    document.querySelector<HTMLElement>('[data-action="clear-filter"]')?.click();
  }

  const details = target.closest("details");
  const isInClosedSection = details !== null && !details.open;

  if (isInClosedSection) {
    details.open = true;
    clientScrollWhenShown(target, 30);
  }

  return target;
}

/**
 * Scrolls to an element in a section that opened a moment ago. The browser shows the content of a section some frames
 * after the section opens, and it cannot scroll to the element before that.
 *
 * @param target The element.
 * @param frames The maximum number of frames to wait.
 * @returns Nothing.
 *
 * @example
 * clientScrollWhenShown(row, 30);
 */
export function clientScrollWhenShown(target: HTMLElement, frames: number): void {
  if (target.checkVisibility() || frames === 0) {
    target.scrollIntoView();
    return;
  }

  window.requestAnimationFrame(() => clientScrollWhenShown(target, frames - 1));
}

/**
 * Reads the height that the sticky bar and the sticky navigation cover at the top of the page.
 *
 * @returns The scroll padding of the page in pixels.
 *
 * @example
 * clientScrollPadding(); // 80
 */
export function clientScrollPadding(): number {
  return Number.parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop);
}

/**
 * Moves the page to a short distance from a target with no motion, so that the smooth scroll that follows is short.
 * The browser uses more than 1 second for a smooth scroll across some thousand pixels, which is too slow for a jump.
 *
 * @param target The element that the page scrolls to next, or `null` for the top of the page.
 * @returns Nothing.
 *
 * @example
 * clientScrollNear(document.getElementById("memory"));
 */
export function clientScrollNear(target: Element | null): void {
  const distance = target ? target.getBoundingClientRect().top - clientScrollPadding() : -window.scrollY;
  const smoothDistance = 400;

  if (Math.abs(distance) > smoothDistance) {
    window.scrollBy({ top: distance - Math.sign(distance) * smoothDistance, behavior: "instant" });
  }
}

/**
 * Goes to a row or a section: shows it, scrolls to it, and moves the keyboard focus to it.
 *
 * @param id The element ID of a row or a section.
 * @returns Nothing.
 *
 * @example
 * clientGoTo("memory-Memory-limit");
 */
export function clientGoTo(id: string): void {
  const target = clientReveal(id);

  if (!target) {
    return;
  }

  clientScrollNear(target);

  // A new hash makes the browser scroll to the target. Then the hash listener of `clientSections` scrolls again if the target shows later.
  // The same hash gives no event, so scroll here.
  if (window.location.hash === `#${id}`) {
    target.scrollIntoView();
  } else {
    window.location.hash = id;
  }

  // The focus goes to the link of the row or to the heading of the section, so that the next key acts on it.
  target.querySelector<HTMLElement>("a, summary")?.focus({ preventScroll: true });
}

/**
 * Keeps the collapsed sections in the URL, makes the control that collapses or expands all sections, and shows the target of the URL hash.
 *
 * @returns Nothing.
 *
 * @example
 * clientSections();
 */
export function clientSections(): void {
  const all = [...document.querySelectorAll<HTMLDetailsElement>("[data-section] > details")];
  const toggleAll = document.querySelector<HTMLElement>('[data-action="toggle-all"]');
  const label = () => {
    if (toggleAll) {
      toggleAll.textContent = all.some((details) => details.open) ? "Collapse all" : "Expand all";
    }
  };

  all.forEach((details) =>
    details.addEventListener("toggle", () => {
      label();
      clientSyncUrl();
      clientLayoutChanged();
    }),
  );

  toggleAll?.addEventListener("click", () => {
    const isOpen = !all.some((details) => details.open);

    all.forEach((details) => (details.open = isOpen));
  });

  const showHashTarget = () => {
    const id = decodeURIComponent(window.location.hash.slice(1));
    const element = document.getElementById(id);
    const wasShown = element !== null && clientIsShown(element);
    const target = id ? clientReveal(id) : null;

    // The browser cannot scroll to a row behind the filter or in a section that opens now, so scroll again when the row shows.
    if (target && (!wasShown || !target.checkVisibility())) {
      clientScrollWhenShown(target, 30);
    }
  };

  window.addEventListener("hashchange", showHashTarget);
  label();
  showHashTarget();
}

/**
 * Finds the navigation links of the sections that show. The filter hides a section with no match.
 *
 * @returns The links, in the order of the page.
 *
 * @example
 * clientShownNavLinks().map((link) => link.dataset.nav); // ["headers", "env", ...]
 */
export function clientShownNavLinks(): HTMLAnchorElement[] {
  const links = [...document.querySelectorAll<HTMLAnchorElement>("[data-nav]")];

  return links.filter((link) => document.getElementById(link.dataset.nav ?? "")?.getClientRects().length);
}

/**
 * Marks the section in view in the navigation while the page scrolls, and shows the control that goes back to the top.
 * If the navigation is longer than its box, the function also scrolls the navigation to the marked section.
 *
 * @returns Nothing.
 *
 * @example
 * clientNavigation();
 */
export function clientNavigation(): void {
  const nav = document.querySelector<HTMLElement>("[data-nav-root]");
  const marker = document.querySelector<HTMLElement>("[data-nav-marker]");
  const top = document.querySelector<HTMLElement>("[data-top]");
  let isQueued = false;

  if (!nav || !marker) {
    return;
  }

  const update = () => {
    isQueued = false;

    // A section is in view when its top is above the line below the sticky bar.
    const line = clientScrollPadding() + 2;
    const shown = clientShownNavLinks();
    const passed = shown.filter((link) => (document.getElementById(link.dataset.nav ?? "")?.getBoundingClientRect().top ?? Infinity) <= line);
    const isAtEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
    const active = isAtEnd && window.scrollY > 0 ? shown.at(-1) : passed.at(-1);
    // Read the marked link from all links, because the filter can hide the section of the marked link.
    const previous = document.querySelector<HTMLAnchorElement>('[data-nav][aria-current="true"]') ?? undefined;

    if (top) {
      top.dataset.visible = String(window.scrollY > window.innerHeight * 0.6);
    }

    if (previous !== active) {
      previous?.removeAttribute("aria-current");
      active?.setAttribute("aria-current", "true");
    }

    marker.style.setProperty("--sysdump-marker-opacity", active ? "1" : "0");

    if (!active) {
      return;
    }

    marker.style.setProperty("--sysdump-marker-x", `${active.offsetLeft}px`);
    marker.style.setProperty("--sysdump-marker-y", `${active.offsetTop}px`);
    marker.style.setProperty("--sysdump-marker-width", `${active.offsetWidth}px`);
    marker.style.setProperty("--sysdump-marker-height", `${active.offsetHeight}px`);

    // The navigation scrolls as a row on a narrow screen, and as a column on a screen that is not as high as the list.
    const isScrollable = nav.scrollWidth > nav.clientWidth || nav.scrollHeight > nav.clientHeight;

    if (isScrollable && previous !== active) {
      nav.scrollTo({ left: active.offsetLeft - (nav.clientWidth - active.offsetWidth) / 2, top: active.offsetTop - (nav.clientHeight - active.offsetHeight) / 2 });
    }
  };

  // Update one time for each frame, because the browser sends many scroll events in one frame.
  const queue = () => {
    if (!isQueued) {
      isQueued = true;
      window.requestAnimationFrame(update);
    }
  };

  window.addEventListener("scroll", queue, { passive: true });
  window.addEventListener("resize", queue);
  top?.addEventListener("click", () => {
    clientScrollNear(null);
    window.scrollTo({ top: 0 });
  });

  // Make the jump of each link in the page short, before the browser scrolls to the target of the link.
  document.addEventListener("click", (event) => {
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>('a[href^="#"]') : null;
    const id = link ? decodeURIComponent(link.hash.slice(1)) : "";
    const target = document.getElementById(id);

    if (id === "top" || target) {
      clientScrollNear(target);
    }
  });
  update();
}

/**
 * Finds the sections and the rows that have each word of a text, for the jump dialog. With no text, the result is the sections.
 *
 * @param text The text of the search field.
 * @returns The 40 best matches at most. A match in the key comes before a match in the value, and a section comes before a row.
 *
 * @example
 * clientFindEntries("memory limit")[0]; // { id: "memory-Memory-limit", title: "Memory", isSection: false, key: "Memory limit", value: "512.00 MiB" }
 */
export function clientFindEntries(text: string) {
  const terms = text.toLowerCase().split(/\s+/).filter(Boolean);
  const phrase = terms.join(" ");
  const maxResults = 40;
  const sections = [...document.querySelectorAll<HTMLElement>("[data-section]")];

  const entries = sections.flatMap((section) => {
    const title = section.querySelector("h2")?.textContent ?? "";
    const rows = [...section.querySelectorAll<HTMLTableRowElement>("tr[data-row]")].map((row) => {
      const { key, value } = clientReadRow(row);

      return { id: row.id, title, isSection: false, key, value };
    });

    return [{ id: section.id, title, isSection: true, key: title, value: `${rows.length} rows` }, ...rows];
  });

  return entries
    .filter((entry) => (terms.length === 0 ? entry.isSection : terms.every((term) => `${entry.title} ${entry.key} ${entry.value}`.toLowerCase().includes(term))))
    .map((entry) => {
      const key = entry.key.toLowerCase();

      // The rank is the position of the first condition that is true: 0 for the same text, 1 for the start of the key, 2 for a part of the key, 3 for a value.
      const rank = [key === phrase, key.startsWith(phrase), key.includes(phrase), true].indexOf(true);

      return { entry, rank: entry.isSection ? rank - 0.5 : rank };
    })
    .sort((a, b) => a.rank - b.rank)
    .slice(0, maxResults)
    .map(({ entry }) => entry);
}

/**
 * Makes the jump dialog: a search field that finds a section or a row by its name or its value, and goes to it.
 *
 * @returns Nothing.
 *
 * @example
 * clientPalette();
 */
export function clientPalette(): void {
  const dialog = document.querySelector<HTMLDialogElement>("[data-palette]");
  const list = document.querySelector<HTMLElement>("[data-palette-list]");
  const input = dialog?.querySelector<HTMLInputElement>("input");
  const opener = document.querySelector<HTMLElement>('[data-action="open-palette"]');
  let selected = 0;

  if (!dialog || !list || !input) {
    return;
  }

  const select = (index: number) => {
    const options = [...list.querySelectorAll<HTMLElement>("[role=option]")];

    selected = Math.max(0, Math.min(index, options.length - 1));
    options.forEach((option, position) => option.setAttribute("aria-selected", String(position === selected)));
    options[selected]?.scrollIntoView({ block: "nearest" });
    input.setAttribute("aria-activedescendant", options[selected]?.id ?? "");
  };

  const render = () => {
    const options = clientFindEntries(input.value).map((entry, index) => {
      const option = document.createElement("li");
      const key = document.createElement("span");
      const meta = document.createElement("span");
      const value = document.createElement("span");

      option.id = `palette-option-${index}`;
      option.className = "vbg-custom-palette-option";
      option.setAttribute("role", "option");
      option.dataset.target = entry.id;
      key.textContent = entry.key;
      key.className = "vbg-custom-fit";
      meta.textContent = entry.isSection ? "Section" : entry.title;
      meta.className = "vbg-custom-palette-meta";
      value.textContent = entry.value.slice(0, 200);
      value.className = "vbg-custom-palette-value vbg-custom-fit";
      option.append(key, meta, value);

      return option;
    });

    list.replaceChildren(...options);

    if (options.length === 0) {
      const empty = document.createElement("li");

      empty.className = "vbg-custom-palette-option vbg-custom-palette-meta";
      empty.textContent = "No section and no row has this text.";
      list.append(empty);
    }

    select(0);
  };

  const go = (option: Element | null | undefined) => {
    const id = option instanceof HTMLElement ? option.dataset.target : undefined;

    if (id) {
      dialog.close();
      clientGoTo(id);
    }
  };

  opener?.addEventListener("click", () => {
    input.value = "";
    render();
    dialog.showModal();
  });
  input.addEventListener("input", render);
  input.addEventListener("keydown", (event) => {
    const step = event.key === "ArrowDown" ? 1 : event.key === "ArrowUp" ? -1 : 0;

    if (step !== 0) {
      event.preventDefault();
      select(selected + step);
    }

    if (event.key === "Enter") {
      event.preventDefault();
      go(list.querySelector('[aria-selected="true"]'));
    }
  });
  list.addEventListener("click", (event) => go(event.target instanceof Element ? event.target.closest("[role=option]") : null));

  // A click on the backdrop is a click on the dialog element itself, because the content covers the box of the dialog.
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) {
      dialog.close();
    }
  });
}

/**
 * Adds the copy controls to each row, and makes the control that copies the redacted snapshot as Markdown.
 * The controls are not in the tab order, because 2 more stops for each row make the keyboard path too long. The keys `c` and `r` copy the row in focus.
 *
 * @returns Nothing.
 *
 * @example
 * clientCopyControls();
 */
export function clientCopyControls(): void {
  const controls = [
    { kind: "value", text: "Copy value", title: "Copy the value. With the focus in the row, press c" },
    { kind: "row", text: "Copy row", title: "Copy the key and the value. With the focus in the row, press r" },
  ];

  document.querySelectorAll<HTMLElement>("[data-actions]").forEach((cell) => {
    const buttons = controls.map(({ kind, text, title }) => {
      const button = document.createElement("button");

      button.type = "button";
      button.className = "vbg-custom-copy vbg-custom-small-button";
      button.dataset.copy = kind;
      button.textContent = text;
      button.title = title;
      button.tabIndex = -1;

      return button;
    });

    cell.append(...buttons);
  });

  // One listener on the page serves the 2 controls of each row and the Markdown control.
  document.addEventListener("click", (event) => {
    const element = event.target instanceof Element ? event.target : null;
    const button = element?.closest<HTMLElement>("[data-copy]");
    const markdownLink = element?.closest<HTMLAnchorElement>('[data-action="copy-markdown"]');

    if (button) {
      clientCopyRow(button);
    }

    if (markdownLink) {
      event.preventDefault();
      clientCopyMarkdown(markdownLink);
    }
  });
}

/**
 * Copies the value or the full row of a copy control, and marks the control for a short time.
 *
 * @param button The copy control of a row.
 * @returns A promise that resolves after the copy.
 *
 * @example
 * await clientCopyRow(button); // The clipboard has "PATH=/usr/bin" for the "Copy row" control of an environment variable.
 */
export async function clientCopyRow(button: HTMLElement): Promise<void> {
  const row = button.closest<HTMLTableRowElement>("tr[data-row]");

  if (!row) {
    return;
  }

  const { key, value } = clientReadRow(row);
  const isEnv = row.closest<HTMLElement>("[data-section]")?.dataset.rowFormat === "env";

  if (button.dataset.copy === "row") {
    // An environment variable gets the form of a shell assignment.
    await clientCopy(`${key}${isEnv ? "=" : ": "}${value}`, `Copied the row ${key}`);
  } else {
    await clientCopy(value, `Copied the value of ${key}`);
  }

  button.dataset.copied = "true";
  window.setTimeout(() => (button.dataset.copied = "false"), 1200);
}

/**
 * Downloads the redacted snapshot as Markdown and copies it.
 *
 * @param link The link to the Markdown route.
 * @returns A promise that resolves after the copy.
 *
 * @example
 * await clientCopyMarkdown(link);
 */
export async function clientCopyMarkdown(link: HTMLAnchorElement): Promise<void> {
  try {
    const response = await fetch(link.href);
    const text = await response.text();

    if (!response.ok) {
      throw new Error(String(response.status));
    }

    await clientCopy(text, `Copied the redacted snapshot as Markdown, ${clientCount(text.length)} characters`);
  } catch {
    // If the request fails, open the Markdown text, so that the reader can copy it by hand.
    window.location.href = link.href;
  }
}

/**
 * Makes the control below a long value show the full value, and then the first lines again.
 *
 * @returns Nothing.
 *
 * @example
 * clientLongValues();
 */
export function clientLongValues(): void {
  document.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest<HTMLElement>('[data-action="expand"]') : null;
    const value = button?.previousElementSibling;

    if (!button || !(value instanceof HTMLElement)) {
      return;
    }

    const isOpen = value.dataset.open !== "true";

    value.dataset.open = String(isOpen);
    button.setAttribute("aria-expanded", String(isOpen));
    button.textContent = isOpen ? "Show less" : (button.dataset.label ?? "Show all");
  });
}

/**
 * Shows the state and the text of a probe in its status line. The line keeps its height, so the text moves no content.
 *
 * @param status The status line of the probe.
 * @param state The state: `idle`, `running`, `pass`, or `fail`.
 * @param text The text.
 * @returns Nothing.
 *
 * @example
 * clientSetStatus(status, "running", "Running");
 */
export function clientSetStatus(status: Element | null | undefined, state: string, text: string): void {
  if (status instanceof HTMLElement) {
    status.dataset.state = state;
    status.textContent = text;
    status.title = text;
  }
}

/**
 * Builds the text for a probe that the server refused because the probe limit is full.
 *
 * @param response The response with status 429.
 * @returns The text, with the wait time from the `Retry-After` header.
 *
 * @example
 * clientLimitText(response); // "Fail: the probe limit is full. Try again in 42 s."
 */
export function clientLimitText(response: Response): string {
  return `Fail: the probe limit is full. Try again in ${response.headers.get("retry-after") ?? "60"} s.`;
}

/**
 * Makes the control of each probe panel run its probe and show the result in the rows of its section.
 * One request to the server gives one text for each probe row. Each row keeps its height, so a result moves no content.
 *
 * @returns Nothing.
 *
 * @example
 * clientProbePanels();
 */
export function clientProbePanels(): void {
  document.querySelectorAll<HTMLAnchorElement>('[data-action="run-probe"]').forEach((link) => {
    const status = link.closest("[data-probe-panel]")?.querySelector("[data-probe-status]");

    clientSetStatus(status, "idle", "Not run");
    link.setAttribute("role", "button");
    link.addEventListener("click", async (event) => {
      event.preventDefault();

      const isRunning = link.getAttribute("aria-disabled") === "true";

      if (isRunning) {
        return;
      }

      link.setAttribute("aria-disabled", "true");
      clientSetStatus(status, "running", `Running. Each request has a timeout of ${link.dataset.timeoutSeconds} s.`);

      const result = await clientRunPanelProbe(link);

      clientSetStatus(status, result.startsWith("Fail") ? "fail" : "pass", result);
      link.removeAttribute("aria-disabled");
    });
  });
}

/**
 * Runs the probe of one panel and shows its result in the probe rows of the section and in the summary.
 *
 * @param link The control of the panel, which links to the route of the probe.
 * @returns The text for the status line. The text starts with "Fail" if the probe gave no result.
 *
 * @example
 * const text = await clientRunPanelProbe(link); // "Done at 12:00:00 UTC. The rows below show the result. Run the probe again for a new result."
 */
export async function clientRunPanelProbe(link: HTMLAnchorElement): Promise<string> {
  try {
    const response = await fetch(link.href);

    if (response.status === 429) {
      return clientLimitText(response);
    }

    if (!response.ok) {
      return `Fail: the answer has status ${response.status}.`;
    }

    const body = await response.json();
    const time = `${new Date().toISOString().slice(11, 19)} UTC`;

    Object.entries<string>(body.rows).forEach(([name, text]) => {
      const value = link.closest("[data-section]")?.querySelector<HTMLElement>(`[data-probe-value="${name}"] [data-value]`);

      if (value) {
        value.textContent = text;
        value.title = text;
        value.classList.remove("vbg-custom-empty");
      }
    });

    if (body.egress) {
      clientShowEgress(body.egress.ipv4?.ip ?? body.egress.ipv6?.ip, time);
    }

    return `Done at ${time}. The rows below show the result. Run the probe again for a new result.`;
  } catch {
    return "Fail: the server did not answer.";
  }
}

/**
 * Shows the egress address of the outbound probe in the summary. The summary keeps one line for the address, so the address moves no content.
 *
 * @param address The egress address, or `undefined` if the probe got no address.
 * @param time The time of the probe.
 * @returns Nothing.
 *
 * @example
 * clientShowEgress("203.0.113.7", "12:00:00 UTC");
 */
export function clientShowEgress(address: string | undefined, time: string): void {
  const link = document.querySelector<HTMLElement>('[data-probe-summary="egress"] a');
  const value = link?.parentElement;

  if (!link || !value) {
    return;
  }

  link.textContent = address ?? "No address";
  value.setAttribute("title", address ?? "The outbound probe got no address");

  if (value.nextElementSibling) {
    value.nextElementSibling.textContent = `Outbound probe at ${time}`;
  }
}

/**
 * Makes each limit probe form run its probe from the browser and show the result in its status line.
 *
 * @returns Nothing.
 *
 * @example
 * clientLimitProbes();
 */
export function clientLimitProbes(): void {
  document.querySelectorAll<HTMLFormElement>("[data-probe-form]").forEach((form) => {
    const status = form.querySelector("[data-probe-status]");
    const button = form.querySelector<HTMLButtonElement>("button[type=submit]");

    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      if (!button || button.disabled) {
        return;
      }

      button.disabled = true;
      clientSetStatus(status, "running", "Running");

      const isWebSocketProbe = form.dataset.probeForm === "ws";
      const text = isWebSocketProbe ? await clientRunWebSocketProbe(form) : await clientRunRequestProbe(form, (progress) => clientSetStatus(status, "running", progress));

      clientSetStatus(status, text.startsWith("Fail") ? "fail" : "pass", text);
      button.disabled = false;
    });
  });
}

/**
 * Runs the WebSocket probe: opens a WebSocket to the server and sends 3 messages, which the server sends back.
 *
 * @param form The form of the probe. Its action is the path of the WebSocket route.
 * @returns A promise of the result text, which starts with "Pass" or "Fail".
 *
 * @example
 * const text = await clientRunWebSocketProbe(form);
 */
export function clientRunWebSocketProbe(form: HTMLFormElement): Promise<string> {
  const start = performance.now();
  const url = new URL(form.action);
  const messageCount = 3;

  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";

  return new Promise((resolve) => {
    const socket = new WebSocket(url);
    const trips: number[] = [];
    let sentAt = 0;
    let openedAfter = 0;

    const send = () => {
      sentAt = performance.now();
      socket.send("sysdump probe");
    };

    socket.addEventListener("open", () => {
      openedAfter = Math.round(performance.now() - start);
      send();
    });
    socket.addEventListener("message", () => {
      trips.push(performance.now() - sentAt);

      if (trips.length === messageCount) {
        socket.close();
        return;
      }

      send();
    });
    socket.addEventListener("close", (event) => {
      if (trips.length < messageCount) {
        const elapsed = Math.round(performance.now() - start);

        resolve(`Fail after ${clientCount(elapsed)} ms: the connection closed with code ${event.code} after ${trips.length} of ${messageCount} messages. The platform, a proxy, or the probe limit refused the upgrade.`);
        return;
      }

      resolve(`Pass: the upgrade took ${clientCount(openedAfter)} ms, and the fastest of ${messageCount} messages came back in ${Math.min(...trips).toFixed(1)} ms. The platform permits WebSocket connections to this server.`);
    });
  });
}

/**
 * Runs the sleep, the stream, or the size probe: sends the request of the form and measures the answer.
 *
 * @param form The form of the probe, which holds the route and the value of the request.
 * @param onProgress Gets a text while the probe runs.
 * @returns A promise of the result text. The text starts with "Pass" or "Fail", or with "Streamed" or "Buffered" for the stream probe.
 *
 * @example
 * const text = await clientRunRequestProbe(form, (progress) => console.log(progress));
 */
export async function clientRunRequestProbe(form: HTMLFormElement, onProgress: (text: string) => void): Promise<string> {
  const kind = form.dataset.probeForm;
  const start = performance.now();
  const elapsed = () => Math.round(performance.now() - start);
  const query = new URLSearchParams();

  new FormData(form).forEach((value, name) => query.set(name, String(value)));

  const timer = window.setInterval(() => onProgress(`Running: ${(elapsed() / 1000).toFixed(1)} s`), 200);

  try {
    const response = await fetch(`${form.action}?${query}`);

    if (response.status === 429) {
      return clientLimitText(response);
    }

    if (!response.ok || !response.body) {
      return `Fail after ${clientCount(elapsed())} ms: the answer has status ${response.status}. The platform stopped the request, or the value is not in the limits.`;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    const arrivals: number[] = [];
    let bytes = 0;
    let text = "";

    // Read the body chunk by chunk, to count the bytes and to record when each chunk arrives.
    for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
      arrivals.push(elapsed());
      bytes += chunk.value.length;

      // The size probe sends many megabytes of zero bytes, so the script does not keep them as text.
      if (kind !== "size") {
        text += decoder.decode(chunk.value, { stream: true });
      }
    }

    if (kind === "sleep") {
      return `Pass: the server answered after ${clientCount(JSON.parse(text).sleptMs)} ms. The platform permits a request of this duration.`;
    }

    if (kind === "size") {
      const expected = Number(response.headers.get("content-length") ?? query.get("bytes"));

      return bytes === expected
        ? `Pass: ${clientCount(bytes)} bytes arrived in ${clientCount(elapsed())} ms. The platform permits a response of this size.`
        : `Fail: ${clientCount(bytes)} of ${clientCount(expected)} bytes arrived in ${clientCount(elapsed())} ms.`;
    }

    return clientStreamResult(text, arrivals, elapsed());
  } catch {
    return `Fail after ${clientCount(elapsed())} ms: the connection closed with no complete answer. The platform or a proxy stopped the request.`;
  } finally {
    window.clearInterval(timer);
  }
}

/**
 * Builds the result text of the stream probe. The probe compares the time that the server used to send the chunks
 * with the time that the chunks used to arrive.
 *
 * @param text The body of the response: one JSON object in each line, with the chunk number, the chunk count, and the send time.
 * @param arrivals The arrival time of each chunk of the body in milliseconds.
 * @param elapsedMs The time of the full request in milliseconds.
 * @returns The result text, which starts with "Streamed", "Buffered", or "Fail".
 *
 * @example
 * clientStreamResult('{"chunk":1,"of":2,"elapsedMs":0}\n{"chunk":2,"of":2,"elapsedMs":500}\n', [20, 520], 530); // "Streamed: 2 chunks arrived over 500 ms, ..."
 */
export function clientStreamResult(text: string, arrivals: number[], elapsedMs: number): string {
  const lines = text.split("\n").filter(Boolean).map((line) => JSON.parse(line));
  const chunkCount = lines[0]?.of ?? "?";
  const sentOver = lines.at(-1)?.elapsedMs ?? 0;
  const arrivedOver = (arrivals.at(-1) ?? 0) - (arrivals[0] ?? 0);

  if (lines.length !== chunkCount) {
    return `Fail after ${clientCount(elapsedMs)} ms: ${lines.length} of ${chunkCount} chunks arrived, then the connection closed.`;
  }

  // If the chunks arrive in less than half of the time that the server used to send them, something held them back.
  const isStreamed = arrivedOver >= sentOver / 2;

  if (!isStreamed) {
    return `Buffered: ${lines.length} chunks arrived in ${clientCount(arrivedOver)} ms, but the server sent them over ${clientCount(sentOver)} ms. The platform or a proxy holds the response until the end.`;
  }

  return `Streamed: ${lines.length} chunks arrived over ${clientCount(arrivedOver)} ms, and the server sent them over ${clientCount(sentOver)} ms. The platform does not hold the response.`;
}

/**
 * Adds the keyboard shortcuts: `/` for the filter, Command or Control with `k` for the jump dialog, `j` and `k` for the next and the previous section,
 * `c` and `r` to copy the row in focus, `t` for the top, and Escape to clear the filter.
 *
 * @returns Nothing.
 *
 * @example
 * clientKeyboard();
 */
export function clientKeyboard(): void {
  const filter = document.querySelector<HTMLInputElement>("#filter");

  // Show the key of the platform in each key hint of the page: Command on a Mac, Control on the other platforms.
  if (!/Mac|iPhone|iPad/.test(navigator.platform)) {
    document.querySelectorAll("kbd").forEach((key) => (key.textContent = key.textContent?.replace("⌘", "Ctrl ") ?? ""));
  }

  document.addEventListener("keydown", (event) => {
    const target = event.target instanceof HTMLElement ? event.target : null;
    const isDialogOpen = document.querySelector("dialog[open]") !== null;
    const isTyping = target !== null && (target.matches("input, textarea, select") || target.isContentEditable);
    const isJumpKey = (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k";

    if (isJumpKey && !isDialogOpen) {
      event.preventDefault();
      document.querySelector<HTMLElement>('[data-action="open-palette"]')?.click();
      return;
    }

    if (event.key === "Escape" && target === filter && filter) {
      document.querySelector<HTMLElement>('[data-action="clear-filter"]')?.click();
      filter.blur();
      return;
    }

    if (isDialogOpen || isTyping || event.metaKey || event.ctrlKey || event.altKey) {
      return;
    }

    if (event.key === "/") {
      event.preventDefault();
      filter?.focus();
      filter?.select();
    }

    if (event.key === "t") {
      document.querySelector<HTMLElement>("[data-top]")?.click();
    }

    if (event.key === "j" || event.key === "k") {
      const links = clientShownNavLinks();
      const current = links.findIndex((link) => link.getAttribute("aria-current") === "true");
      const next = links[Math.max(0, Math.min(current + (event.key === "j" ? 1 : -1), links.length - 1))];

      clientGoTo(next?.dataset.nav ?? "");
    }

    if (event.key === "c" || event.key === "r") {
      target?.closest("tr[data-row]")?.querySelector<HTMLElement>(`[data-copy="${event.key === "c" ? "value" : "row"}"]`)?.click();
    }
  });
}
