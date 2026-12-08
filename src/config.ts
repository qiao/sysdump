// The settings from the environment, and each limit that the README gives. A limit that changes here must also change in the README.

/** The address that the server listens on. The default is loopback, so a local run does not show the environment to the network. The Docker image sets `HOST=0.0.0.0`. */
export const HOST = process.env.HOST ?? "127.0.0.1";

/** The port that the server listens on. */
export const PORT = Number(process.env.PORT ?? 3000);

/** The name of the environment variable that holds the password. */
export const PASSWORD_ENV = "SYSDUMP_PASSWORD";

/** `true` if the server accepts plain HTTP from each host. Plain HTTP sends the password as clear text, so the default refuses it. */
export const ALLOWS_HTTP = process.env.SYSDUMP_ALLOW_HTTP === "1";

/**
 * The directory that holds the Linux system files, such as `/proc/self/status`. The default is the root of the host.
 * The tests set it to a directory of example files, so that the Linux parsers also run on macOS.
 */
export const SYSTEM_ROOT = process.env.SYSDUMP_FS_ROOT ?? "";

/** The minimum length of the password. A shorter password is too easy to guess, because the attempt limit holds only in one process. */
export const MIN_PASSWORD_LENGTH = 12;

/** The path of the sign-in form. */
export const SIGN_IN_PATH = "/login";

/** The time that a session is valid. */
export const SESSION_SECONDS = 3600;

/** The maximum size of the sign-in form body. */
export const MAX_SIGN_IN_BODY_BYTES = 4096;

/** The count of sign-in attempts from all clients that one process accepts in each window. */
export const MAX_ATTEMPTS = 10;

/** The length of the window of the sign-in attempt limit. */
export const ATTEMPT_WINDOW_MS = 60_000;

/** The count of probe requests from all clients that one process accepts in each window. Each probe uses time, memory, or bandwidth of the host. */
export const MAX_PROBES = 30;

/** The length of the window of the probe limit. */
export const PROBE_WINDOW_MS = 60_000;

/** The count of probes that one process runs at the same time, so that long probes cannot hold many connections. */
export const MAX_ACTIVE_PROBES = 4;

/** The maximum wait of the sleep probe. 900 s is the longest request that the common platforms permit, so a longer sleep finds no new limit. */
export const MAX_SLEEP_MS = 900_000;

/** The maximum duration of the stream probe. */
export const MAX_STREAM_MS = 900_000;

/** The minimum time between 2 chunks of the stream probe. */
export const MIN_STREAM_INTERVAL_MS = 100;

/** The maximum time between 2 chunks of the stream probe. */
export const MAX_STREAM_INTERVAL_MS = 60_000;

/** The maximum body of the size probe. 64 MiB is above the response limits of the common platforms, and one request cannot use more bandwidth than that. */
export const MAX_SIZE_BYTES = 64 * 1024 * 1024;

/** The path of the WebSocket probe. */
export const WEBSOCKET_PATH = "/ws";

/** The maximum payload of one WebSocket message. A frame with a longer payload needs the extended length field of RFC 6455. */
export const MAX_WEBSOCKET_PAYLOAD_BYTES = 125;

/** The count of messages that one WebSocket connection accepts. */
export const MAX_WEBSOCKET_MESSAGES = 100;

/** The maximum time that one WebSocket connection stays open. */
export const MAX_WEBSOCKET_MS = 30_000;

/** The time after which each outbound request and the DNS lookup stop. */
export const OUTBOUND_TIMEOUT_MS = 3000;

/** The count of characters that the server keeps from the body of an outbound response. */
export const MAX_OUTBOUND_BODY_CHARACTERS = 4096;

/** The time after which a style download stops. It limits the start delay when the host has no internet access. */
export const STYLE_DOWNLOAD_TIMEOUT_MS = 5000;

/** The text that the page shows in place of the password, the session cookie, and each secret value of the redacted view. */
export const REDACTED = "[redacted]";

/** The text that the page shows for a value that is an empty string. */
export const EMPTY_TEXT = "Empty string";

/** The text of a probe row before the reader runs the probe. */
export const NOT_RUN_TEXT = "Not run";
