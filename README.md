# sysdump

A minimal probe for cloud runtimes. Deploy it to a platform, open the page, and see what your code really gets: request headers, environment variables, instance, CPU, memory, filesystem, container limits, security context, network, clock, and runtime data. On-demand probes test the outbound network and the limits of the platform.

The default view shows all values, so the page is always behind a password. A [redacted view](#share-a-snapshot) hides secret values.

It has no runtime dependencies and no build step. Node.js 24 runs the TypeScript source directly: `server.ts` starts the server, and [`src/`](#files) has one file for each job.

Run it with Node.js 24 or later:

```sh
node server.ts
```

Or run it with Docker:

```sh
docker build -t sysdump .
docker run -p 3000:3000 sysdump
```

Then open http://localhost:3000 and sign in.

## Set the password

Set the password with the `SYSDUMP_PASSWORD` environment variable or with the `--password` flag. The flag wins. The password must have 12 characters or more.

```sh
SYSDUMP_PASSWORD="$(openssl rand -base64 24)" node server.ts
docker run -p 3000:3000 -e SYSDUMP_PASSWORD sysdump
```

Use the environment variable where you can, because `ps` shows the flag to other users of the host.

If you set no password, the server makes a random password of 192 bits at each start and prints it one time to stderr:

```
No password is set, so sysdump made this password:

  <password>

Each start and each instance makes a different password. Set SYSDUMP_PASSWORD on a platform that keeps logs or runs more than one instance.
```

## Routes

Each route needs a session. Each response has `Cache-Control: no-store`, but `/style.css`, `/app.js`, and `/noscript.css` have `private, max-age=86400`.

| Route | Result |
|---|---|
| `/` | The page. With `Accept: application/json`, the JSON output |
| `/json` | The snapshot as JSON |
| `/markdown` | The redacted snapshot as Markdown tables |
| `/?redact=1`, `/json?redact=1` | The redacted view of the page and of the JSON output |
| `/?q=<text>` | The page with only the rows that have the text |
| `/?collapsed=<section>,<section>` | The page with these sections closed |
| `/network`, `/clock` | The [outbound probes](#outbound-probes) |
| `/sleep`, `/stream`, `/size`, `/ws` | The [limit probes](#limit-probes) |

## Use the page

- The summary at the top shows the platform, the region, the usable memory, the usable CPUs, the instance, the egress IP (after you run the outbound probe), the Node.js version, and the OS. Each fact links to its row
- The navigation lists each section with its row count and marks the section in view. It is a sidebar on a wide screen and a row below the top bar on a narrow screen
- The filter shows only the rows that have the typed text, in each section, with a count of the matches
- Each section heading opens and closes its section. The key of each row is a link to the row, such as `#env-PATH`
- The URL keeps the filter, the closed sections, and the view, so a copy of the URL gives the same page
- With no JavaScript, the navigation links, the filter (press Enter), and the sections work. The probe controls then open the JSON result

| Key | Action |
|---|---|
| `/` | Go to the filter. `Esc` clears it |
| `Cmd+K` or `Ctrl+K` | Open the jump dialog, which finds a section or a row by name or value |
| `j`, `k` | Go to the next or the previous section |
| `c`, `r` | Copy the value or the row that has the keyboard focus |
| `t` | Go back to the top |

## JSON output

`/json` gives the same data as the page with stable keys and machine values (bytes, seconds, numbers, `null` for a value that the host does not have).

```sh
curl -s -c cookie.txt -d "password=$SYSDUMP_PASSWORD" https://<host>/login -o /dev/null
curl -s -b cookie.txt https://<host>/json | jq .summary
```

```ts
interface JsonSnapshot {
  /** Changes when a key gets a new name or a new meaning. */
  schemaVersion: 1;
  collectedAt: string;
  /** `true` for `/json?redact=1`. */
  redacted: boolean;
  /** platform, region, usableMemory (bytes), usableCpus, instanceId, uptime (seconds), node, os. */
  summary: Record<string, JsonValue>;
  /** The routes of the on-demand probes: `{ outbound: "/network", clock: "/clock" }`. */
  probes: Record<string, string>;
  /** One object for each section of the page, such as `sections.memory.total`. */
  sections: Record<string, Record<string, JsonValue>>;
}
```

To compare 2 runtimes, save the output of each and compare the files. Values such as the uptime and the free memory change with each request.

```sh
diff <(jq -S .sections a.json) <(jq -S .sections b.json)
```

## Outbound probes

The page sends no request to a different host until you run a probe. Each outbound request stops after 3 seconds.

| Route | Requests from the host | Result |
|---|---|---|
| `/network` | HTTPS to `1.1.1.1` and `[2606:4700:4700::1111]` (`/cdn-cgi/trace`), HTTPS to `www.google.com/generate_204`, 1 DNS lookup of `www.google.com` | Egress IPv4 and IPv6 address, IPv4 and IPv6 reach, DNS, connect, TLS, and first-byte time |
| `/clock` | HTTPS to `www.google.com/generate_204` | Clock skew against the `Date` header, with an accuracy of approximately 0.5 seconds |

## Limit probes

Each probe tests one limit of the platform with a real request to this server.

| Route | Test | Cap |
|---|---|---|
| `/sleep?ms=<n>` | The server waits, then answers. Shows the maximum request duration | 900,000 ms |
| `/stream?ms=<n>&interval=<n>` | The server sends one line at each interval. Shows if the platform streams or buffers | 900,000 ms, interval 100 ms to 60,000 ms |
| `/size?bytes=<n>` | The server sends a body of this size. Shows the maximum response size | 67,108,864 bytes (64 MiB) |
| `/ws` | WebSocket upgrade. The server sends each text message back | 125 bytes for each message, 100 messages, 30 seconds |

A value above the cap gets status 400. One instance accepts 30 probes in each minute (outbound and limit probes together) and runs 4 probes at the same time, then answers with status 429 and a `Retry-After` header. `/ws` accepts only a page of the same origin.

## Share a snapshot

The default view shows all values, because that is the purpose of the tool. The page states which view is on.

- **Show the redacted view** (`/?redact=1`) shows `[redacted]` in place of secret values
- **Copy as Markdown (redacted)** copies the redacted snapshot as Markdown tables (`/markdown`)

The redacted view hides a value in 2 cases:

1. The name of the environment variable or the header has `PASSWORD`, `SECRET`, `TOKEN`, or a similar long text in any position (such as `PGPASSWORD`), or has a short secret word as a full word, such as `KEY`, `AUTH`, `COOKIE`, or `SESSION`.
2. The value has the shape of a secret in any section: a private key, a JSON Web Token, a `Bearer` or `Basic` credential, a password in a URL, or a long random text.

IP addresses, hostnames, and paths still show. Read the text before you share it.

## How the protection works

- Each route and each method needs a session. A client with no session gets status 401 and the sign-in page
- The session cookie is valid for 1 hour. A new password stops all sessions
- The page shows `[redacted]` in place of the password and the session cookie
- One process accepts 10 sign-in attempts in each minute from all clients, then answers with status 429
- The server refuses plain HTTP with status 403, because plain HTTP sends the password as clear text. `localhost` is the exception. A proxy that ends TLS must send `x-forwarded-proto: https`. On a network that you trust, set `SYSDUMP_ALLOW_HTTP=1` to permit plain HTTP

## Limits

- On a platform that runs more than one instance, set `SYSDUMP_PASSWORD`. Without it, each instance makes a different password, and the platform keeps each password in its logs
- The attempt limit is in the memory of one process. With 5 instances, a client gets 50 attempts in each minute. Use a long random password
- A health check with no session gets status 401
- Where the platform has its own access control, such as Vercel Deployment Protection, turn it on also
- Remove the deployment when the work is done
- The probe limit is in the memory of one process, the same as the attempt limit
- On macOS and on a platform that hides a Linux system file, the value shows "Not available" with the reason, and the JSON output has `null`

## Develop

```sh
pnpm install
pnpm test
```

`SYSDUMP_FS_ROOT` sets a directory that the server reads the Linux system files from, such as `<root>/proc/self/status`. The tests use it to run the Linux parsers on example files. Do not set it in a deployment.

### Files

```
request
  │
  ▼
server.ts ── security headers ─► transport check ─► POST /login ─► session check ─► files ─► route table
                                  (sign-in.ts)      (sign-in.ts)   (sign-in.ts)    (assets.ts)   │
                                                                                                 ▼
             /, /json, /markdown:  collect.ts + linux.ts ─► redact.ts ─► html.ts | json.ts | markdown.ts
             /sleep, /stream, /size: probes.ts     /network, /clock: outbound.ts     /ws: websocket.ts
```

| File | Job |
|---|---|
| `server.ts` | Starts the server. Holds the path of each request and the route table |
| `src/config.ts` | The settings from the environment and each limit |
| `src/sign-in.ts` | The password, the session cookie, the transport check, the sign-in page |
| `src/assets.ts` | Downloads the styles and the fonts at the start. Builds `/style.css` and `/app.js` |
| `src/rows.ts` | The data shapes: a snapshot has sections, a section has rows |
| `src/collect.ts`, `src/linux.ts` | One collector for each section. `linux.ts` reads `/proc` and `/sys` |
| `src/redact.ts` | The redacted view. The page, the JSON output, and the Markdown output use it |
| `src/summary.ts` | The 8 facts at the top of the page and in the JSON `summary` |
| `src/html.ts`, `src/json.ts`, `src/markdown.ts` | One file for each output |
| `src/probes.ts`, `src/websocket.ts`, `src/outbound.ts` | The limit probes, the WebSocket probe, the outbound probes |
| `src/client.ts` | The browser script. The server sends its functions as `/app.js` |
| `src/respond.ts`, `src/rate-limit.ts`, `src/text.ts` | Helpers that more than one file uses |
| `src/page.css`, `src/sign-in.css`, `src/noscript.css` | The styles of the server, on top of the brand stylesheet |
