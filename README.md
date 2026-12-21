# test-freenet

A tiny stateless UDP probe and a from-scratch experimental Freenet node. No
WebSocket API is required.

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

## Experimental node

Start a node with a live gateway seed:

```bash
cargo run --release -- node --data-dir ./node-live \
  --seed 5.9.111.215:31337,25836988b1d2449f7971a3c553dc896619a170d9c6ad46e75c2443778d70585a
```

Keep it running. The node dials the gateway, sends `CONNECT`, dials returned
acceptors, and logs `*** RING JOINED ***` once an acceptor connection is
verified. Failed join attempts use bounded backoff and random targets after the
first try; `ConnectFailed` is sent for unreachable acceptors. The process logs
a periodic status line while alive.

In another terminal, make a GET through the running node's Unix socket:

```bash
cargo run --release -- node get <contract-id-base58>
```

The client auto-selects `.freenet-node/node.sock` or the only `*/node.sock` under
the current directory. Use `--data-dir ./node-live` to select that node's socket
explicitly, `--socket PATH` for a direct override, or set
`FREENET_NODE_SOCKET`. If several candidate sockets exist, the client lists
them and asks for `--data-dir`/`--socket`.

The node picks the connected peer closest to the contract's ring location and
returns the state to the client process. Binary state is printed as hex; UTF-8
state is printed as text. Stop the node and start it again without `--seed`:
it reloads the gateway and learned peers from `peers.json`, reconnects, and
issues fresh CONNECT joins.

The running node can be inspected through the same Unix socket; all query
commands print JSON:

```bash
cargo run --release -- node status
cargo run --release -- node connections
cargo run --release -- node ring
cargo run --release -- node peers
cargo run --release -- node events --limit 30
```

Socket selection uses the same auto-discovery; add `--data-dir ./node-live` or
`--socket PATH` if needed.

- `status`: identity, observed address/location, ring state
  (`isolated`/`gateway_only`/`joined`), joined-once history, counts, uptime.
- `connections`: established links (direction, gateway/ring roles, versions,
  packet/ping/pong counters, last payload and NetMessage kinds, rx ages) and
  pending outbound/inbound/verifying handshakes.
- `ring`: state and acceptor/gateway counts; connected peers sorted by location
  with shortest/directional distances and nearest clockwise/counter-clockwise
  neighbors.
- `peers`: persisted peer book, bootstrap flag, connection/retry state.
- `events`: recent in-memory transitions since startup, including timeout
  diagnostics (last payload, counters, silence age).

The node persists its identity (`identity.key`) and peer book (`peers.json`),
accepts incoming transport handshakes (including simultaneous dials), accepts a
bounded number of incoming CONNECT requests and dials joiners back for hole
punching, and keeps ring connections alive with Ping/Pong. Once it has a direct
acceptor neighbor, further CONNECT requests and GET routing prefer that peer;
the gateway is used as bootstrap/fallback. Learned non-gateway peers are dropped
after eight failed reconnects. It still does not store or host contracts and
ignores background DHT maintenance messages. Incoming GET requests are
forwarded when possible. Treat this as an experimental wire-level node, not a
full storage/ring participant.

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
