# test-freenet

A tiny, stateless UDP client that fetches a Freenet contract's state through
public gateways. No local node or WebSocket API required.

## Usage

```bash
cargo run --release -- [options] <contract-id-base58>          # default GET
cargo run --release -- get [options] <contract-id-base58>
cargo run --release -- connect [options] <contract-id-base58|location|self>
```

```
-v, --verbose          Print handshake and response details to stderr
    --raw              Write raw state bytes to stdout
    --max-bytes N      Limit text/hexdump output (default: 1024)
    --gateway G,P      Use HOST:PORT,PUBKEYHEX instead of defaults (repeatable)
    --htl N            Hops-to-live (default: 10; TTL for connect)
    --timeout SECS     Per-gateway response deadline (default: 15)
    --dial             After CONNECT Response, dial the acceptor directly
    --dial-timeout SECS     Per-acceptor direct dial deadline (default: 3)
    --dial-interval-ms N    Intro retry interval during direct dial (default: 200)
    --dial-attempts N       Max acceptors to dial per gateway transaction (default: 3)
    --rounds N              CONNECT transactions per gateway when dialing fails (default: 2)
    --round-delay-ms N      Pause between failed CONNECT rounds (default: 500)
```

With no contract id, a random one is queried. `connect` takes a contract id
(location derived from it), an explicit location in `[0, 1]` like `0.433`,
`self` (location derived from the gateway-observed external address), or omits
it for a random location; returned CONNECT messages are printed to stderr.
Targeting `self` usually improves acceptor acceptance because peer locations in
Freenet are derived from addresses. With `--dial`, the client starts the UDP
transport handshake as soon as the first `Response` arrives, keeps listening to
the gateway and dials additional acceptors concurrently as further `Response`s
arrive (`--dial-attempts` bounds acceptors per transaction). Failed acceptors trigger `ConnectFailed` on the same transaction,
and failed transactions are retried in fresh rounds on the same gateway
(`--rounds`, `--round-delay-ms`). Success requires a verified Ping/Pong. Failures
report per-acceptor counters (`sent`/`recv`/`intros`/`acks`/`confirms`).

By default all known public gateways are queried. A one-line summary per
gateway is printed to stderr (`status`, reported `hops`, bytes, digest), and the
state is written once to stdout if the gateways agree. Mismatches or failures
exit non-zero. With a single `--gateway`, the state is simply printed.

For multi-gateway `connect`, success means at least one gateway produced a
terminal CONNECT response (or, with `--dial`, at least one direct acceptor
connection succeeded). With `--dial`, remaining gateways are skipped after the
first successful direct connection. Peers must pass the same bidirectional
protocol-version compatibility check as freenet-core.

Output is curl-like: valid UTF-8 is printed as-is, binary state as a hexdump
preview, and `--raw` writes the exact bytes.

## Experimental node slice

```bash
cargo run --release -- node --listen 127.0.0.1:40100 --data-dir ./node-b
# copy the printed pubkey, then in another terminal:
cargo run --release -- node --listen 127.0.0.1:40101 --data-dir ./node-a \
  --seed 127.0.0.1:40100,<node-b-pubkey-hex>
```

Use `--listen 0.0.0.0:0` (the default) when dialing public peers. A loopback
listener cannot reach non-loopback seeds. The first live check is:

```bash
cargo run --release -- node --data-dir ./node-live \
  --seed 5.9.111.215:31337,25836988b1d2449f7971a3c553dc896619a170d9c6ad46e75c2443778d70585a
```

Look for `handshake ack`, `connected ... verified=true`, and `saved peer` in
the output, then inspect `./node-live/peers.json`. Stop the node and start it
again without `--seed`; it reloads the gateway from the peer book and redials
it. This verifies the transport handshake only; the node does not yet send a
CONNECT join or participate in the ring, so gateways may eventually drop it.

This first slice only exercises the transport/peer layer. It persists a node
identity and a peer book (`identity.key`, `peers.json`), accepts and initiates
the UDP handshake, confirms liveness with Ping/Pong, and redials saved peers
after a restart. Inbound peers cannot yet be saved by public key because the
transport handshake does not carry the peer's static key. There is no ring,
routing, storage, or DHT behavior yet, and a running node must be restarted
cold for code changes.

## Notes

- GET is read-only; `connect` is only a diagnostic probe. `--dial` completes
  the transport handshake and Ping/Pong to the acceptor but does not join the
  ring or keep the connection alive. No PUT/UPDATE/SUBSCRIBE or local
  node/WebSocket support.
- `hops` is reported by the gateway/responder; the protocol does not prove
  which node stored the state.
- Direct UDP to a gateway, not private.
- `connect self --dial` is the recommended probe: it aims the CONNECT at the
  location derived from this host's observed external address.
- Protocol details are pinned in `src/wire.rs` and may change.
