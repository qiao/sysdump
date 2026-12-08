// The WebSocket probe /ws. The server has no WebSocket library, so this file does the handshake of RFC 6455 and reads small frames only.

import { createHash } from "node:crypto";
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";

import { MAX_WEBSOCKET_MESSAGES, MAX_WEBSOCKET_MS, MAX_WEBSOCKET_PAYLOAD_BYTES, WEBSOCKET_PATH } from "./config.ts";
import { endProbe, takeProbeSlot } from "./probes.ts";
import { readUrl } from "./respond.ts";

/** The data of one WebSocket connection. */
interface WebSocketConnection {
  /** The bytes that came from the client and are not a complete frame yet. */
  pending: Buffer;
  messageCount: number;
}

// RFC 6455 gives this fixed text for the handshake.
const WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OPCODE_TEXT = 0x1;
const OPCODE_CLOSE = 0x8;
const OPCODE_PING = 0x9;
const OPCODE_PONG = 0xa;

const CLOSE_NORMAL = 1000;
const CLOSE_PROTOCOL = 1002;
const CLOSE_POLICY = 1008;
const CLOSE_TOO_LARGE = 1009;

// The time that a client gets to close its side after the close frame of the server.
const CLOSE_GRACE_MS = 1000;

// The first byte of each frame that the server sends has this bit, which says that the frame is the last frame of its message.
const FINAL_FRAME = 0x80;

/**
 * Examines if a request is for the path of the WebSocket probe.
 *
 * @param request The request.
 * @returns `true` if the path is `/ws`.
 *
 * @example
 * createServer({ shouldUpgradeCallback: isWebSocketPath }, listener);
 */
export function isWebSocketPath(request: IncomingMessage): boolean {
  return readUrl(request)?.pathname === WEBSOCKET_PATH;
}

/**
 * Refuses an upgrade request with a status code and closes the connection.
 *
 * @param socket The connection.
 * @param status The HTTP status code.
 * @returns Nothing.
 *
 * @example
 * refuseUpgrade(socket, 401);
 */
export function refuseUpgrade(socket: Duplex, status: number): void {
  const answer = `HTTP/1.1 ${status} Refused\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n`;

  // Destroy the socket after the answer, so that a client that does not close its side holds no connection.
  socket.end(answer, () => socket.destroy());
}

/**
 * Accepts a WebSocket upgrade request for `/ws`. The probe sends each text message back to the client.
 * The caller examines the transport and the session first.
 *
 * @param request The upgrade request.
 * @param socket The connection.
 * @returns Nothing.
 *
 * @example
 * upgradeToWebSocket(request, socket);
 */
export function upgradeToWebSocket(request: IncomingMessage, socket: Duplex): void {
  const refusal = getUpgradeRefusal(request);

  if (refusal !== undefined) {
    refuseUpgrade(socket, refusal);
    return;
  }

  // Take the place in the probe limit last, because only an accepted connection releases it.
  const isOverProbeLimit = takeProbeSlot() !== undefined;

  if (isOverProbeLimit) {
    refuseUpgrade(socket, 429);
    return;
  }

  const accept = createHash("sha1").update(`${request.headers["sec-websocket-key"]}${WEBSOCKET_GUID}`).digest("base64");
  const connection: WebSocketConnection = { pending: Buffer.alloc(0), messageCount: 0 };

  // The timer closes a connection that stays open, so that one client cannot hold a place in the probe limit.
  const timer = setTimeout(() => closeWebSocket(socket, CLOSE_POLICY), MAX_WEBSOCKET_MS);

  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  socket.once("close", () => {
    clearTimeout(timer);
    endProbe();
  });
  socket.on("data", (data: Buffer) => {
    connection.pending = Buffer.concat([connection.pending, data]);
    answerFrames(socket, connection);
  });
}

/**
 * Examines an upgrade request that has a session: the path, the origin, and the WebSocket headers.
 *
 * @param request The upgrade request.
 * @returns The status code of the refusal, or `undefined` if the request is a correct WebSocket handshake.
 *
 * @example
 * const status = getUpgradeRefusal(request); // 403 for a page of a different origin
 */
function getUpgradeRefusal(request: IncomingMessage): number | undefined {
  // Node.js before 24.9 sends each request with an Upgrade header to the upgrade listener, also for a different path.
  if (!isWebSocketPath(request)) {
    return 404;
  }

  // If a page of a different origin opens the socket, refuse the request, because a browser sends no preflight for a WebSocket.
  const origin = request.headers.origin;
  const isFromOtherOrigin = origin !== undefined && (!URL.canParse(origin) || new URL(origin).host !== request.headers.host);

  if (isFromOtherOrigin) {
    return 403;
  }

  const isWebSocketRequest = request.headers.upgrade?.toLowerCase() === "websocket" && Boolean(request.headers["sec-websocket-key"]);

  if (!isWebSocketRequest) {
    return 400;
  }

  return undefined;
}

/**
 * Answers each complete frame in the pending bytes: a text frame gets the same text, a ping gets a pong, and each other frame ends the connection.
 *
 * @param socket The connection.
 * @param connection The data of the connection. The function removes each frame that it answers from the pending bytes, and counts the frame.
 * @returns Nothing.
 *
 * @example
 * connection.pending = Buffer.concat([connection.pending, data]);
 * answerFrames(socket, connection);
 */
function answerFrames(socket: Duplex, connection: WebSocketConnection): void {
  // A frame from a client has 2 header bytes, 4 mask bytes, and the payload.
  const headerLength = 6;

  while (connection.pending.length >= 2) {
    const [first, second] = connection.pending;
    const opcode = first & 0x0f;
    const isMasked = (second & 0x80) !== 0;
    const payloadLength = second & 0x7f;

    // A client must mask each frame. A length above 125 needs the extended length field, which this probe does not read.
    const isTooLarge = payloadLength > MAX_WEBSOCKET_PAYLOAD_BYTES;

    if (!isMasked || isTooLarge) {
      closeWebSocket(socket, isTooLarge ? CLOSE_TOO_LARGE : CLOSE_PROTOCOL);
      return;
    }

    const frameLength = headerLength + payloadLength;

    if (connection.pending.length < frameLength) {
      return;
    }

    const mask = connection.pending.subarray(2, headerLength);
    const payload = connection.pending.subarray(headerLength, frameLength).map((byte, index) => byte ^ mask[index % 4]);

    connection.pending = connection.pending.subarray(frameLength);
    connection.messageCount += 1;

    const isOverLimit = connection.messageCount > MAX_WEBSOCKET_MESSAGES;
    const isText = opcode === OPCODE_TEXT;
    const isPing = opcode === OPCODE_PING;

    // A close frame from the client, a frame type that the probe does not read, or too many messages: end the connection.
    if (isOverLimit || (!isText && !isPing)) {
      closeWebSocket(socket, isOverLimit ? CLOSE_POLICY : CLOSE_NORMAL);
      return;
    }

    socket.write(Buffer.concat([Buffer.from([FINAL_FRAME | (isPing ? OPCODE_PONG : OPCODE_TEXT), payload.length]), payload]));
  }
}

/**
 * Sends a close frame and ends the connection.
 *
 * @param socket The connection.
 * @param code The WebSocket close code.
 * @returns Nothing.
 *
 * @example
 * closeWebSocket(socket, 1000);
 */
function closeWebSocket(socket: Duplex, code: number): void {
  // Stop the frame reader, because the server must write nothing after the close frame.
  socket.removeAllListeners("data");
  socket.end(Buffer.from([FINAL_FRAME | OPCODE_CLOSE, 2, code >> 8, code & 0xff]));

  // Destroy the socket after a short time, because a client that does not close its side holds the connection and its place in the probe limit.
  setTimeout(() => socket.destroy(), CLOSE_GRACE_MS).unref();
}
