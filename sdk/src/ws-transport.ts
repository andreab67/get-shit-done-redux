/**
 * WebSocket Transport — broadcasts GSD events as JSON over WebSocket.
 *
 * Implements TransportHandler. Starts a WebSocketServer on a given port
 * and JSON-serializes each event to all connected clients.
 *
 * Binding: defaults to `127.0.0.1` (loopback only). Callers that need
 * LAN/remote exposure must pass `host` explicitly — the event stream is
 * unauthenticated and carries verbatim tool inputs/outputs (file contents,
 * commit messages, user prompts), so exposing it on a non-loopback interface
 * is opt-in.
 */

import { WebSocketServer, WebSocket } from 'ws';
import type { GSDEvent, TransportHandler } from './types.js';

export interface WSTransportOptions {
  port: number;
  /**
   * Interface to bind. Default `'127.0.0.1'` (loopback). Set to `'0.0.0.0'`
   * or another address to expose the stream on additional interfaces — only
   * after fronting it with auth/tunnel (the stream itself has no handshake
   * or origin check).
   */
  host?: string;
}

/** Default bind host — loopback only. */
export const DEFAULT_WS_HOST = '127.0.0.1';

export class WSTransport implements TransportHandler {
  private readonly port: number;
  private readonly host: string;
  private server: WebSocketServer | null = null;
  private closing = false;

  constructor(options: WSTransportOptions) {
    this.port = options.port;
    this.host = options.host ?? DEFAULT_WS_HOST;
  }

  /**
   * Start the WebSocket server on the configured host:port.
   * Resolves once the server is listening.
   */
  async start(): Promise<void> {
    if (this.closing) return;

    return new Promise<void>((resolve, reject) => {
      try {
        this.server = new WebSocketServer({ port: this.port, host: this.host });
        this.server.on('listening', () => {
          if (this.host !== '127.0.0.1' && this.host !== '::1' && this.host !== 'localhost') {
            // Non-loopback bind: the stream is unauthenticated. Surface a
            // one-line warning so the operator sees it in stderr.
            try {
              process.stderr.write(
                `⚠️ gsd-sdk WS transport bound to ${this.host}:${this.port} — events are unauthenticated. ` +
                  `Bind to loopback (default) or front with a tunnel/proxy that adds auth.\n`,
              );
            } catch {
              // ignore — stderr write must not block start
            }
          }
          resolve();
        });
        this.server.on('error', (err) => reject(err));
      } catch (err) {
        reject(err);
      }
    });
  }

  /**
   * Broadcast a GSD event as JSON to all connected clients.
   * Never throws — wraps each client.send in try/catch.
   */
  onEvent(event: GSDEvent): void {
    try {
      if (!this.server) return;

      const payload = JSON.stringify(event);

      for (const client of this.server.clients) {
        if (client.readyState === WebSocket.OPEN) {
          try {
            client.send(payload);
          } catch {
            // Ignore individual client send errors
          }
        }
      }
    } catch {
      // TransportHandler contract: onEvent must never throw
    }
  }

  /**
   * Close all client connections and shut down the server.
   * Safe to call before start() — sets a closing flag.
   */
  close(): void {
    this.closing = true;

    if (!this.server) return;

    // Terminate all clients
    for (const client of this.server.clients) {
      try {
        client.terminate();
      } catch {
        // Ignore client close errors
      }
    }

    // Close the server
    try {
      this.server.close();
    } catch {
      // Ignore server close errors
    }

    this.server = null;
  }
}
