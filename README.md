# test-freenet

A tiny, stateless UDP client that fetches a Freenet contract's state through
public gateways. No local node or WebSocket API required.

## Usage

```bash
cargo run --release -- <contract-id-base58> [options]
```

```
-v, --verbose          Print handshake and response details to stderr
    --raw              Write raw state bytes to stdout
    --max-bytes N      Limit text/hexdump output (default: 1024)
    --gateway G,P      Use HOST:PORT,PUBKEYHEX instead of defaults (repeatable)
    --htl N            Hops-to-live for the GET request (default: 10)
    --timeout SECS     Per-gateway response deadline (default: 15)
```

With no contract id, a random one is queried.

By default all known public gateways are queried. A one-line summary per
gateway is printed to stderr (`status`, reported `hops`, bytes, digest), and the
state is written once to stdout if the gateways agree. Mismatches or failures
exit non-zero. With a single `--gateway`, the state is simply printed.

Output is curl-like: valid UTF-8 is printed as-is, binary state as a hexdump
preview, and `--raw` writes the exact bytes.

## Notes

- Read-only GET; no PUT/UPDATE/SUBSCRIBE and no local node/WebSocket support.
- `hops` is reported by the gateway/responder; the protocol does not prove
  which node stored the state.
- Direct UDP to a gateway, not private.
- Protocol details are pinned in `src/wire.rs` and may change.
