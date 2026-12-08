// The text helpers that more than one file uses: the text forms of numbers and errors, HTML text, and the parse of `key: value` lines.

const HTML_ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

/**
 * Formats a byte count with a binary unit.
 *
 * @param bytes The byte count.
 * @returns The formatted value, such as `1.50 GiB`.
 *
 * @example
 * formatBytes(1536); // "1.50 KiB"
 */
export function formatBytes(bytes: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const exponent = Math.min(Math.floor(Math.log2(Math.max(bytes, 1)) / 10), units.length - 1);

  if (exponent === 0) {
    return `${bytes} B`;
  }

  return `${(bytes / 1024 ** exponent).toFixed(2)} ${units[exponent]}`;
}

/**
 * Formats a number with a comma between each group of 3 digits, so that a person can read a large count.
 *
 * @param count The number.
 * @returns The formatted number, with 3 decimal places at most.
 *
 * @example
 * formatCount(17179869184); // "17,179,869,184"
 */
export function formatCount(count: number): string {
  return count.toLocaleString("en-US", { maximumFractionDigits: 3 });
}

/**
 * Formats a duration with days, hours, minutes, and seconds. The text starts at the first unit that is not 0.
 *
 * @param seconds The duration in seconds.
 * @returns The formatted duration.
 *
 * @example
 * formatDuration(3725.4); // "1h 2m 5s"
 * formatDuration(8); // "8s"
 */
export function formatDuration(seconds: number): string {
  const parts = [`${Math.floor(seconds / 86400)}d`, `${Math.floor((seconds % 86400) / 3600)}h`, `${Math.floor((seconds % 3600) / 60)}m`, `${Math.floor(seconds % 60)}s`];
  const first = parts.findIndex((part) => !part.startsWith("0"));

  return parts.slice(first === -1 ? parts.length - 1 : first).join(" ");
}

/**
 * Replaces the characters that HTML reads as markup, because headers and environment values can hold markup.
 *
 * @param value The text.
 * @returns The text that is safe in HTML content and in an attribute value with quotation marks.
 *
 * @example
 * escapeHtml('<a href="x">'); // "&lt;a href=&quot;x&quot;&gt;"
 */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => HTML_ESCAPES[character] ?? character);
}

/**
 * Reads the error code of a caught value, such as `ENETUNREACH` or `EACCES`.
 *
 * @param error The value from a `catch`.
 * @returns The code. If the value has no code, the name of the error.
 *
 * @example
 * toErrorCode(Object.assign(new Error("read-only"), { code: "EROFS" })); // "EROFS"
 */
export function toErrorCode(error: unknown): string {
  if (!(error instanceof Error)) {
    return String(error);
  }

  return "code" in error && typeof error.code === "string" ? error.code : error.name;
}

/**
 * Reads the lines of a text that have a key, a separator, and a value, such as `/proc/self/status` or `/etc/os-release`.
 *
 * @param text The text, with one pair in each line.
 * @param separator The text between the key and the value.
 * @returns One `[key, value]` pair for each line that has the separator, in the order of the lines. Each value has no space at its ends.
 *
 * @example
 * parseFields("Name:\tnode\nSeccomp:\t2", ":"); // [["Name", "node"], ["Seccomp", "2"]]
 */
export function parseFields(text: string, separator: string): [string, string][] {
  return text
    .split("\n")
    .filter((line) => line.includes(separator))
    .map((line) => {
      const index = line.indexOf(separator);

      return [line.slice(0, index), line.slice(index + separator.length).trim()];
    });
}

/**
 * Makes each name of a list unique. A name that repeats, such as the name of a network interface, gets a numeric suffix.
 *
 * @param names The names.
 * @returns The names in the same order, where the second use of a name has the suffix `-2`, the third use `-3`.
 *
 * @example
 * toUniqueNames(["lo", "eth0", "eth0"]); // ["lo", "eth0", "eth0-2"]
 */
export function toUniqueNames(names: string[]): string[] {
  const counts = new Map<string, number>();

  return names.map((name) => {
    const count = (counts.get(name) ?? 0) + 1;

    counts.set(name, count);

    return count === 1 ? name : `${name}-${count}`;
  });
}
