// The settings from the environment, and each limit that the README gives. A limit that changes here must also change in the README.

// Listen on loopback by default, so a local run does not show the environment to the network. The Docker image sets HOST=0.0.0.0.
export const HOST = process.env.HOST ?? "127.0.0.1";
export const PORT = Number(process.env.PORT ?? 3000);

export const PASSWORD_ENV = "SYSDUMP_PASSWORD";

// Plain HTTP sends the password as clear text, so the server refuses it unless this variable is "1".
export const ALLOWS_HTTP = process.env.SYSDUMP_ALLOW_HTTP === "1";

// The server reads the Linux system files, such as /proc/self/status, below this directory.
// The tests set it to a directory of example files, so that the Linux parsers also run on macOS.
export const SYSTEM_ROOT = process.env.SYSDUMP_FS_ROOT ?? "";

// A shorter password is too easy to guess, because the attempt limit holds only in one process.
export const MIN_PASSWORD_LENGTH = 12;

export const SIGN_IN_PATH = "/login";
export const SESSION_SECONDS = 3600;
export const MAX_SIGN_IN_BODY_BYTES = 4096;

// One process accepts this many sign-in attempts from all clients in each window.
export const MAX_ATTEMPTS = 10;
export const ATTEMPT_WINDOW_MS = 60_000;

// One process accepts this many probe requests from all clients in each window, because each probe uses time, memory, or bandwidth of the host.
export const MAX_PROBES = 30;
export const PROBE_WINDOW_MS = 60_000;

// One process runs this many probes at the same time, so that long probes cannot hold many connections.
export const MAX_ACTIVE_PROBES = 4;

// 900 s is the longest request that the common platforms permit, so a longer sleep finds no new limit.
export const MAX_SLEEP_MS = 900_000;
export const MAX_STREAM_MS = 900_000;
export const MIN_STREAM_INTERVAL_MS = 100;
export const MAX_STREAM_INTERVAL_MS = 60_000;

// 64 MiB is above the response limits of the common platforms, and one request cannot use more bandwidth than that.
export const MAX_SIZE_BYTES = 64 * 1024 * 1024;

export const WEBSOCKET_PATH = "/ws";

// A frame with a longer payload needs the extended length field of RFC 6455.
export const MAX_WEBSOCKET_PAYLOAD_BYTES = 125;
export const MAX_WEBSOCKET_MESSAGES = 100;
export const MAX_WEBSOCKET_MS = 30_000;

// Each outbound request and the DNS lookup stop after this time.
export const OUTBOUND_TIMEOUT_MS = 3000;
export const MAX_OUTBOUND_BODY_CHARACTERS = 4096;

// Limits the startup delay when the host has no internet access.
export const STYLE_DOWNLOAD_TIMEOUT_MS = 5000;

// The page shows this text in place of the password, the session cookie, and each secret value of the redacted view.
export const REDACTED = "[redacted]";

// The page shows this text for a value that is an empty string.
export const EMPTY_TEXT = "Empty string";

// The text of a probe row before the reader runs the probe.
export const NOT_RUN_TEXT = "Not run";
