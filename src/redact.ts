// The redacted view: the view of the sections that a person can share. The page, the JSON output, and the Markdown output use this one redaction.

import { REDACTED } from "./config.ts";
import type { JsonValue, Row, Section } from "./rows.ts";

// The redacted view hides the value of a variable or a header whose name has one of these texts in any position, such as PGPASSWORD
// or NGROK_AUTHTOKEN. Each text is long, so a name that has it by chance is rare.
const SECRET_NAME_PARTS = ["apikey", "credential", "passphrase", "passwd", "password", "secret", "token"];

// The redacted view also hides the value if one full word of the name is in this list. These words are short,
// so a match in any position hides too much: "author" has "auth", and "monkey" has "key".
const SECRET_NAME_WORDS: ReadonlySet<string> = new Set([
  "auth", "authorization", "bearer", "cert", "certificate", "cookie", "cookies", "dsn", "jwt", "key", "keys",
  "oidc", "otp", "pass", "private", "pwd", "salt", "session", "sig", "signature",
]);

// The sections where the label of a row is the name of a variable or a header.
const SECTIONS_WITH_SECRET_NAMES: ReadonlySet<string> = new Set(["headers", "env"]);

// The redacted view hides each part of a value that has one of these shapes, in each section.
const SECRET_SHAPES = [
  // A private key in PEM format.
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  // A JSON Web Token: 3 base64url parts, where the first part starts with the encoded text {".
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g,
  // The value of an Authorization header.
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  // The password in a URL, such as postgres://user:password@host. The password ends at the last @ before the path, because a password can have an @.
  /(?<=:\/\/[^\s:/@]*:)[^\s/]+(?=@)/g,
  // Token formats of common services, which start with a fixed prefix.
  /\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_\w{20,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAIza[\w-]{35}/g,
  // Hexadecimal text of 32 characters or more, such as a hash or a key.
  /\b[a-f0-9]{32,}\b/gi,
];

// Text of 32 characters or more with no space and no slash. `looksRandom` then examines if the text looks random.
const LONG_TOKEN = /[A-Za-z0-9+_=-]{32,}/g;

/**
 * Examines if a request asks for the redacted view.
 *
 * @param url The request URL.
 * @returns `true` if the query has `redact=1`.
 *
 * @example
 * isRedactedView(new URL("http://localhost/?redact=1")); // true
 */
export function isRedactedView(url: URL): boolean {
  return url.searchParams.get("redact") === "1";
}

/**
 * Replaces the secret values of the sections, for a view that a person can share.
 * The function finds a secret by the name of its variable or header, and by the shape of the value in each section.
 * It does not hide IP addresses, hostnames, or paths.
 *
 * @param sections The sections with all values.
 * @returns New sections, where each secret value is `[redacted]`.
 *
 * @example
 * const shared = redactSections(await collectSections(request.headers, 1));
 */
export function redactSections(sections: Section[]): Section[] {
  return sections.map((section) => {
    const hasSecretNames = SECTIONS_WITH_SECRET_NAMES.has(section.id);

    const rows = section.rows.map((row) => {
      const hasSecretName = hasSecretNames && isSecretName(row.label);

      // A secret by its name loses its full value, and also its raw value and its hint, which can hold the same secret.
      return hasSecretName ? { label: row.label, value: REDACTED } : redactRow(row);
    });

    return { ...section, rows };
  });
}

/**
 * Examines if the name of a variable or a header shows that its value is a secret.
 *
 * @param name The name, such as `DATABASE_PASSWORD`, `x-api-key`, or `sessionToken`.
 * @returns `true` if the name has a long secret text in any position, or if one word of the name is a short secret word.
 *
 * @example
 * isSecretName("STRIPE_SECRET_KEY"); // true
 * isSecretName("PGPASSWORD"); // true, because the name has "password"
 * isSecretName("GIT_AUTHOR_NAME"); // false, because "author" is a different word than "auth"
 */
function isSecretName(name: string): boolean {
  const lowerName = name.toLowerCase();
  const hasSecretPart = SECRET_NAME_PARTS.some((part) => lowerName.includes(part));

  // Split at each character that is not a letter or a digit, and between a small letter and a capital letter.
  const words = name.split(/[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])/);

  return hasSecretPart || words.some((word) => SECRET_NAME_WORDS.has(word.toLowerCase()));
}

/**
 * Replaces each secret shape in the value of a row. The raw value for the JSON output gets the same change.
 *
 * @param row The row.
 * @returns The row with no secret shape.
 *
 * @example
 * redactRow({ label: "Arguments", value: "node app.ts --db postgres://user:example@db.example/app" }).value; // "node app.ts --db postgres://user:[redacted]@db.example/app"
 */
function redactRow(row: Row): Row {
  if (row.raw === undefined) {
    return { ...row, value: redactText(row.value) };
  }

  return { ...row, value: redactText(row.value), raw: redactJson(row.raw) };
}

/**
 * Replaces each secret shape in a JSON value. The function goes into each array and each object.
 *
 * @param value The JSON value.
 * @returns The value with no secret shape.
 *
 * @example
 * redactJson(["node", "postgres://user:example@db.example/app"]); // ["node", "postgres://user:[redacted]@db.example/app"]
 */
function redactJson(value: JsonValue): JsonValue {
  if (typeof value === "string") {
    return redactText(value);
  }

  if (Array.isArray(value)) {
    return value.map(redactJson);
  }

  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, redactJson(entry)]));
  }

  return value;
}

/**
 * Replaces each part of a text that has the shape of a secret: a known token format, a password in a URL, or long random text.
 *
 * @param text The text.
 * @returns The text with `[redacted]` in place of each secret shape.
 *
 * @example
 * redactText("Authorization: Bearer abcdefgh12345678"); // "Authorization: [redacted]"
 */
function redactText(text: string): string {
  const withNoKnownShape = SECRET_SHAPES.reduce((result, shape) => result.replace(shape, REDACTED), text);

  return withNoKnownShape.replace(LONG_TOKEN, (token) => (looksRandom(token) ? REDACTED : token));
}

/**
 * Examines if a long token looks like random text. A word, a path part, or a number has only 1 or 2 of the 3 character classes.
 *
 * @param token A token of 32 characters or more with no space.
 * @returns `true` if the token has a digit, a small letter, and a capital letter.
 *
 * @example
 * looksRandom("Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A"); // true
 * looksRandom("node_modules-with-a-very-long-directory-name"); // false
 */
function looksRandom(token: string): boolean {
  return /[0-9]/.test(token) && /[a-z]/.test(token) && /[A-Z]/.test(token);
}
