// The data of one request, and the plain text and JSON responses that more than one file sends.

import type { IncomingMessage, ServerResponse } from "node:http";

/** A value that JSON can hold. */
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/** The data that a route gets for one request. */
export interface RouteContext {
  request: IncomingMessage;
  response: ServerResponse;
  /** The request URL. The origin is a placeholder, because a route uses only the path and the query. */
  url: URL;
  /** The position of the request in the requests of this instance. The first request has the number 1. */
  requestNumber: number;
}

/** Sends the response of one GET route. The server calls a route only for a client with a session. */
export type Route = (context: RouteContext) => Promise<void> | void;

/**
 * Reads the URL of a request. The origin is a placeholder, because the server uses only the path and the query.
 *
 * @param request The request.
 * @returns The URL, or `null` if the request target is not a correct URL, such as `//[`.
 *
 * @example
 * readUrl(request)?.pathname; // "/json"
 */
export function readUrl(request: IncomingMessage): URL | null {
  return URL.parse(request.url ?? "/", "http://localhost");
}

/**
 * Sends a plain text body.
 *
 * @param response The response.
 * @param status The status code.
 * @param text The text of the body, with no line break at the end.
 * @returns Nothing.
 *
 * @example
 * sendText(response, 404, "Not found");
 */
export function sendText(response: ServerResponse, status: number, text: string): void {
  response.writeHead(status, { "content-type": "text/plain" }).end(`${text}\n`);
}

/**
 * Sends a JSON body.
 *
 * @param response The response.
 * @param status The status code.
 * @param body The value to send.
 * @returns Nothing.
 *
 * @example
 * sendJson(response, 200, { sleptMs: 1000 });
 */
export function sendJson(response: ServerResponse, status: number, body: JsonValue): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8" }).end(`${JSON.stringify(body, null, 2)}\n`);
}
