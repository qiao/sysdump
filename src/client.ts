// The browser script of the page.
//
// The functions in this file run in the browser, not in the server. The server sends the source text of each exported function
// as /app.js, so each function uses only browser APIs and the other functions of this file. TypeScript examines them with the server code.

/**
 * Starts each part of the browser script. The page works with no script: the script adds the filter while typing,
 * the mark of the section in view, the jump dialog, the copy controls, and the probe results in the page.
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
  clientProbes();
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
 * Reads the key and the value of a row from the page.
 *
 * @param row The table row.
 * @returns The key, and the full value also when the page shows only its first lines. An empty value gives an empty text.
 *
 * @example
 * const { key, value } = clientReadRow(row); // { key: "PATH", value: "/usr/bin" }
 */
export function clientReadRow(row: HTMLTableRowElement): { key: string; value: string } {
  const [keyCell, valueCell] = row.cells;
  const holder = valueCell?.querySelector("[data-value]") ?? valueCell;
  const isEmpty = valueCell?.querySelector("[data-empty]") !== null;

  return { key: keyCell?.textContent ?? "", value: isEmpty ? "" : (holder?.textContent ?? "") };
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

  if (viewLink) {
    const other = new URL(url);

    other.hash = "";
    other.searchParams.delete("redact");

    if (!url.searchParams.has("redact")) {
      other.searchParams.set("redact", "1");
    }

    viewLink.href = other.href;
  }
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
    let matchCount = 0;

    sections.forEach((section) => {
      const details = section.querySelector("details");
      const rows = [...section.querySelectorAll<HTMLTableRowElement>("tr[data-row]")];
      const navLink = document.querySelector<HTMLElement>(`[data-nav="${section.id}"]`);

      // Keep the open state from before the filter, because the filter opens each section with a match.
      if (query && !wasFiltering) {
        section.dataset.wasOpen = String(details?.open ?? true);
      }

      const matches = rows.filter((row) => {
        const { key, value } = clientReadRow(row);
        const isMatch = !query || `${key}\n${value || "empty string"}`.toLowerCase().includes(query);

        row.hidden = !isMatch;

        return isMatch;
      }).length;

      matchCount += matches;
      section.hidden = Boolean(query) && matches === 0;

      if (details && query) {
        details.open = true;
      }

      if (details && !query && wasFiltering) {
        details.open = section.dataset.wasOpen !== "false";
      }

      const sectionCount = section.querySelector<HTMLElement>("[data-section-count]");

      if (sectionCount) {
        sectionCount.textContent = query ? `${matches} of ${rows.length} rows` : `${rows.length} rows`;
      }

      const navCount = navLink?.querySelector("[data-nav-count]");

      if (navLink && navCount instanceof HTMLElement) {
        // A section with no rows, such as the limit probes, shows its own count when no filter is on.
        const shown = query || rows.length > 0 ? matches : Number(navCount.dataset.total ?? 0);

        navCount.textContent = String(shown);
        navLink.dataset.empty = String(shown === 0);
      }
    });

    input.dataset.filtering = String(Boolean(query));
    count.textContent = query ? `${matchCount.toLocaleString("en-US")} of ${total.toLocaleString("en-US")}` : `${total.toLocaleString("en-US")} rows`;

    if (clear) {
      clear.hidden = !query;
    }

    if (noMatch) {
      noMatch.hidden = !query || matchCount > 0;
    }

    // The title and the summary do not show during a filter, so that the matches start near the top of the page.
    document.querySelectorAll<HTMLElement>("[data-hide-in-filter]").forEach((part) => (part.hidden = Boolean(query)));

    clientSyncUrl();
    window.dispatchEvent(new Event("scroll"));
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

  const isHidden = target.hidden || target.closest<HTMLElement>("[data-section]")?.hidden;

  if (isHidden) {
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
 * Reports if the filter and the collapsed sections let an element show.
 *
 * @param element A row or a section.
 * @returns `true` if the element is not behind the filter and not in a closed section.
 *
 * @example
 * clientIsShown(row); // false for a row in a collapsed section
 */
export function clientIsShown(element: HTMLElement): boolean {
  const isBehindFilter = element.hidden || element.closest<HTMLElement>("[data-section]")?.hidden === true;
  const isInClosedSection = element.closest("details")?.open === false;

  return !isBehindFilter && !isInClosedSection;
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
  const padding = Number.parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop);
  const distance = target ? target.getBoundingClientRect().top - padding : -window.scrollY;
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
      window.dispatchEvent(new Event("scroll"));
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
  const links = [...document.querySelectorAll<HTMLAnchorElement>("[data-nav]")];
  let isQueued = false;

  if (!nav || !marker) {
    return;
  }

  const update = () => {
    isQueued = false;

    // A section is in view when its top is above the line below the sticky bar.
    const line = Number.parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) + 2;
    const shown = links.filter((link) => document.getElementById(link.dataset.nav ?? "")?.getClientRects().length);
    const passed = shown.filter((link) => (document.getElementById(link.dataset.nav ?? "")?.getBoundingClientRect().top ?? Infinity) <= line);
    const isAtEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
    const active = isAtEnd && window.scrollY > 0 ? shown.at(-1) : passed.at(-1);
    const previous = links.find((link) => link.getAttribute("aria-current") === "true");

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
 * Makes the jump dialog: a search field that finds a section or a row by its name or its value, and goes to it.
 * With no text, the list shows the sections.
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
  const maxResults = 40;
  let selected = 0;

  if (!dialog || !list || !input) {
    return;
  }

  // Show the key of the platform: Command on a Mac, Control on the other platforms.
  if (!/Mac|iPhone|iPad/.test(navigator.platform)) {
    document.querySelectorAll("kbd").forEach((key) => (key.textContent = key.textContent?.replace("⌘", "Ctrl ") ?? ""));
  }

  const select = (index: number) => {
    const options = [...list.querySelectorAll<HTMLElement>("[role=option]")];

    selected = Math.max(0, Math.min(index, options.length - 1));
    options.forEach((option, position) => option.setAttribute("aria-selected", String(position === selected)));
    options[selected]?.scrollIntoView({ block: "nearest" });
    input.setAttribute("aria-activedescendant", options[selected]?.id ?? "");
  };

  const render = () => {
    const terms = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    const first = terms.join(" ");
    const sections = [...document.querySelectorAll<HTMLElement>("[data-section]")];

    const entries = sections.flatMap((section) => {
      const title = section.querySelector("h2")?.textContent ?? "";
      const rows = [...section.querySelectorAll<HTMLTableRowElement>("tr[data-row]")].map((row) => ({ id: row.id, title, isSection: false, ...clientReadRow(row) }));

      return [{ id: section.id, title, isSection: true, key: title, value: `${rows.length} rows` }, ...rows];
    });

    const results = entries
      .filter((entry) => (terms.length === 0 ? entry.isSection : terms.every((term) => `${entry.title} ${entry.key} ${entry.value}`.toLowerCase().includes(term))))
      .map((entry) => {
        const key = entry.key.toLowerCase();
        const rank = key === first ? 0 : key.startsWith(first) ? 1 : key.includes(first) ? 2 : 3;

        return { entry, rank: entry.isSection ? rank - 0.5 : rank };
      })
      .sort((a, b) => a.rank - b.rank)
      .slice(0, maxResults);

    list.replaceChildren(
      ...results.map(({ entry }, index) => {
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
      }),
    );

    if (results.length === 0) {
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
  document.querySelectorAll<HTMLElement>("[data-actions]").forEach((cell) => {
    const buttons = [
      ["value", "Copy value", "Copy the value. With the focus in the row, press c"],
      ["row", "Copy row", "Copy the key and the value. With the focus in the row, press r"],
    ].map(([kind = "", text = "", title = ""]) => {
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

  document.addEventListener("click", async (event) => {
    const element = event.target instanceof Element ? event.target : null;
    const button = element?.closest<HTMLElement>("[data-copy]");
    const row = button?.closest<HTMLTableRowElement>("tr[data-row]");

    if (button && row) {
      const { key, value } = clientReadRow(row);
      const isEnv = row.closest<HTMLElement>("[data-section]")?.dataset.rowFormat === "env";
      const isRowCopy = button.dataset.copy === "row";

      await clientCopy(isRowCopy ? `${key}${isEnv ? "=" : ": "}${value}` : value, isRowCopy ? `Copied the row ${key}` : `Copied the value of ${key}`);
      button.dataset.copied = "true";
      window.setTimeout(() => (button.dataset.copied = "false"), 1200);
    }

    const markdown = element?.closest<HTMLAnchorElement>('[data-action="copy-markdown"]');

    if (markdown) {
      event.preventDefault();

      try {
        const response = await fetch(markdown.href);
        const text = await response.text();

        if (!response.ok) {
          throw new Error(String(response.status));
        }

        await clientCopy(text, `Copied the redacted snapshot as Markdown, ${text.length.toLocaleString("en-US")} characters`);
      } catch {
        // If the request fails, open the Markdown text, so that the reader can copy it by hand.
        window.location.href = markdown.href;
      }
    }
  });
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
 * Runs one limit probe from the browser and measures the result.
 *
 * @param kind The probe: `sleep`, `stream`, `size`, or `ws`.
 * @param form The form of the probe, which holds the value of the request.
 * @param onProgress Gets a text while the probe runs.
 * @returns A promise of the result text. The text starts with "Pass" or "Fail", or with "Streamed" or "Buffered" for the stream probe.
 *
 * @example
 * const text = await clientRunProbe("sleep", form, (progress) => console.log(progress));
 */
export async function clientRunProbe(kind: string, form: HTMLFormElement, onProgress: (text: string) => void): Promise<string> {
  const start = performance.now();
  const elapsed = () => Math.round(performance.now() - start);
  const count = (value: number) => value.toLocaleString("en-US");
  const query = new URLSearchParams();

  new FormData(form).forEach((value, name) => query.set(name, String(value)));

  if (kind === "ws") {
    return new Promise((resolve) => {
      const socket = new WebSocket(`${window.location.protocol === "https:" ? "wss" : "ws"}://${window.location.host}/ws`);
      const trips: number[] = [];
      let sentAt = 0;
      let openedAfter = 0;

      socket.addEventListener("open", () => {
        openedAfter = elapsed();
        sentAt = performance.now();
        socket.send("sysdump probe");
      });
      socket.addEventListener("message", () => {
        trips.push(performance.now() - sentAt);

        if (trips.length === 3) {
          socket.close();
          return;
        }

        sentAt = performance.now();
        socket.send("sysdump probe");
      });
      socket.addEventListener("close", (event) => {
        const fastest = Math.min(...trips);

        resolve(
          trips.length === 3
            ? `Pass: the upgrade took ${count(openedAfter)} ms, and the fastest of 3 messages came back in ${fastest.toFixed(1)} ms. The platform permits WebSocket connections to this server.`
            : `Fail after ${count(elapsed())} ms: the connection closed with code ${event.code} after ${trips.length} of 3 messages. The platform, a proxy, or the probe limit refused the upgrade.`,
        );
      });
    });
  }

  const timer = window.setInterval(() => onProgress(`Running: ${(elapsed() / 1000).toFixed(1)} s`), 200);

  try {
    const response = await fetch(`${form.action}?${query}`);

    if (response.status === 429) {
      return `Fail: the probe limit is full. Try again in ${response.headers.get("retry-after") ?? "60"} s.`;
    }

    if (!response.ok || !response.body) {
      return `Fail after ${count(elapsed())} ms: the answer has status ${response.status}. The platform stopped the request, or the value is not in the limits.`;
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

      if (kind !== "size") {
        text += decoder.decode(chunk.value, { stream: true });
      }
    }

    if (kind === "sleep") {
      return `Pass: the server answered after ${count(JSON.parse(text).sleptMs)} ms. The platform permits a request of this duration.`;
    }

    if (kind === "size") {
      const expected = Number(response.headers.get("content-length") ?? query.get("bytes"));

      return bytes === expected
        ? `Pass: ${count(bytes)} bytes arrived in ${count(elapsed())} ms. The platform permits a response of this size.`
        : `Fail: ${count(bytes)} of ${count(expected)} bytes arrived in ${count(elapsed())} ms.`;
    }

    const lines = text.split("\n").filter(Boolean).map((line) => JSON.parse(line));
    const sentOver = lines.at(-1)?.elapsedMs ?? 0;
    const arrivedOver = (arrivals.at(-1) ?? 0) - (arrivals[0] ?? 0);
    const isComplete = lines.length === lines[0]?.of;

    // If the chunks arrive in less than half of the time that the server used to send them, something held them back.
    const isStreamed = arrivedOver >= sentOver / 2;

    if (!isComplete) {
      return `Fail after ${count(elapsed())} ms: ${lines.length} of ${lines[0]?.of ?? "?"} chunks arrived, then the connection closed.`;
    }

    return isStreamed
      ? `Streamed: ${lines.length} chunks arrived over ${count(arrivedOver)} ms, and the server sent them over ${count(sentOver)} ms. The platform does not hold the response.`
      : `Buffered: ${lines.length} chunks arrived in ${count(arrivedOver)} ms, but the server sent them over ${count(sentOver)} ms. The platform or a proxy holds the response until the end.`;
  } catch {
    return `Fail after ${count(elapsed())} ms: the connection closed with no complete answer. The platform or a proxy stopped the request.`;
  } finally {
    window.clearInterval(timer);
  }
}

/**
 * Makes the probe controls show their result in the page. The space of each result is in the page from the start,
 * so a result that arrives later moves no content.
 *
 * @returns Nothing.
 *
 * @example
 * clientProbes();
 */
export function clientProbes(): void {
  const setStatus = (status: Element | null | undefined, state: string, text: string) => {
    if (status instanceof HTMLElement) {
      status.dataset.state = state;
      status.textContent = text;
      status.title = text;
    }
  };

  // The outbound probes: one request to the server, which gives one text for each probe row of the section.
  document.querySelectorAll<HTMLAnchorElement>('[data-action="run-probe"]').forEach((link) => {
    const status = link.closest("[data-probe-panel]")?.querySelector("[data-probe-status]");
    const section = link.closest("[data-section]");

    setStatus(status, "idle", "Not run");
    link.setAttribute("role", "button");
    link.addEventListener("click", async (event) => {
      event.preventDefault();

      if (link.getAttribute("aria-disabled") === "true") {
        return;
      }

      link.setAttribute("aria-disabled", "true");
      setStatus(status, "running", "Running. Each request has a timeout of 3 s.");

      try {
        const response = await fetch(link.href);

        if (!response.ok) {
          const isLimit = response.status === 429;

          setStatus(status, "fail", isLimit ? `Fail: the probe limit is full. Try again in ${response.headers.get("retry-after") ?? "60"} s.` : `Fail: the answer has status ${response.status}.`);
          return;
        }

        const body = await response.json();

        Object.entries<string>(body.rows).forEach(([name, text]) => {
          const value = section?.querySelector<HTMLElement>(`[data-probe-value="${name}"] [data-value]`);

          if (value) {
            value.textContent = text;
            value.title = text;
            value.classList.remove("vbg-custom-empty");
          }
        });
        const time = `${new Date().toISOString().slice(11, 19)} UTC`;
        const address = body.egress?.ipv4?.ip ?? body.egress?.ipv6?.ip;
        const summaryLink = document.querySelector<HTMLElement>('[data-probe-summary="egress"] a');

        // The summary keeps one line for the egress address, so the address moves no content.
        if (summaryLink && body.egress) {
          summaryLink.textContent = address ?? "No address";
          summaryLink.parentElement?.setAttribute("title", address ?? "The outbound probe got no address");

          const detail = summaryLink.parentElement?.nextElementSibling;

          if (detail) {
            detail.textContent = `Outbound probe at ${time}`;
          }
        }

        setStatus(status, "pass", `Done at ${time}. The rows below show the result. Run the probe again for a new result.`);
      } catch {
        setStatus(status, "fail", "Fail: the server did not answer.");
      } finally {
        link.removeAttribute("aria-disabled");
      }
    });
  });

  // The limit probes: the browser measures the answer of the route.
  document.querySelectorAll<HTMLFormElement>("[data-probe-form]").forEach((form) => {
    const status = form.querySelector("[data-probe-status]");
    const button = form.querySelector<HTMLButtonElement>("button[type=submit]");

    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      if (!button || button.disabled) {
        return;
      }

      button.disabled = true;
      setStatus(status, "running", "Running");

      const text = await clientRunProbe(form.dataset.probeForm ?? "", form, (progress) => setStatus(status, "running", progress));

      setStatus(status, text.startsWith("Fail") ? "fail" : "pass", text);
      button.disabled = false;
    });
  });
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
      const links = [...document.querySelectorAll<HTMLElement>("[data-nav]")].filter((link) => document.getElementById(link.dataset.nav ?? "")?.getClientRects().length);
      const current = links.findIndex((link) => link.getAttribute("aria-current") === "true");
      const next = links[Math.max(0, Math.min(current + (event.key === "j" ? 1 : -1), links.length - 1))];

      clientGoTo(next?.dataset.nav ?? "");
    }

    if (event.key === "c" || event.key === "r") {
      target?.closest("tr[data-row]")?.querySelector<HTMLElement>(`[data-copy="${event.key === "c" ? "value" : "row"}"]`)?.click();
    }
  });
}
