---
type: Fixed
pr: XXXX
---
**`gsd-sdk` WebSocket event-transport now binds to loopback (`127.0.0.1`) by default** — previously `new WebSocketServer({ port })` was called without a `host` option, so Node bound the unauthenticated event stream to `::` (all IPv6 + IPv4 interfaces). Anyone on the same LAN could connect to `ws://<dev-machine>:<port>` and receive every event — including verbatim tool inputs/outputs (file contents from `Read`, commit messages, user prompts, agent responses). `WSTransport` now accepts a new optional `host` option (default `'127.0.0.1'`) and the CLI exposes a matching `--ws-host` flag; when bound to a non-loopback host the transport writes a one-line stderr warning at start. Existing `--ws-port` usage is unchanged for the default loopback case. Closes #XXXX.
