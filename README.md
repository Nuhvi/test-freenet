# test-freenet

A tiny, stateless UDP client that fetches a Freenet contract's state through
public gateways. No local node or WebSocket API required.

## Usage

```bash
cargo run --release -- [options] <contract-id-base58>          # default GET
cargo run --release -- get [options] <contract-id-base58>
cargo run --release -- connect [options] <contract-id-base58|location>
```

```
-v, --verbose          Print handshake and response details to stderr
    --raw              Write raw state bytes to stdout
    --max-bytes N      Limit text/hexdump output (default: 1024)
    --gateway G,P      Use HOST:PORT,PUBKEYHEX instead of defaults (repeatable)
    --htl N            Hops-to-live (default: 10; TTL for connect)
    --timeout SECS     Per-gateway response deadline (default: 15)
    --dial             After CONNECT Response, dial the acceptor directly
```

With no contract id, a random one is queried. `connect` takes a contract id
(location derived from it), an explicit location in `[0, 1]` like `0.433`, or
omits it for a random location; returned CONNECT messages are printed to stderr.
With `--dial`, the client collects any extra `Response`s briefly, attempts the
UDP transport handshake concurrently against the returned acceptor(s), and
prints the result. Failures report per-acceptor counters
(`sent`/`recv`/`intros`/`acks`/`confirms`).

By default all known public gateways are queried. A one-line summary per
gateway is printed to stderr (`status`, reported `hops`, bytes, digest), and the
state is written once to stdout if the gateways agree. Mismatches or failures
exit non-zero. With a single `--gateway`, the state is simply printed.

For multi-gateway `connect`, success means at least one gateway produced a
terminal CONNECT response (or, with `--dial`, at least one direct acceptor
connection succeeded). Peers must pass the same bidirectional protocol-version
compatibility check as freenet-core.

Output is curl-like: valid UTF-8 is printed as-is, binary state as a hexdump
preview, and `--raw` writes the exact bytes.

## Notes

- GET is read-only; `connect` is only a diagnostic probe. `--dial` completes
  the transport handshake and Ping/Pong to the acceptor but does not join the
  ring or keep the connection alive. No PUT/UPDATE/SUBSCRIBE or local
  node/WebSocket support.
- `hops` is reported by the gateway/responder; the protocol does not prove
  which node stored the state.
- Direct UDP to a gateway, not private.
- Protocol details are pinned in `src/wire.rs` and may change.
