# test-freenet — a minimal Freenet contract + a real client (in Rust)

A dead-simple **key/value store** contract, plus a client binary built **directly on
`freenet-stdlib`'s WebSocket client API** (no `fdev`, no shelling out to external tools).
It can create/publish a contract, update its state, read it back, and print diagnostics —
and it can prove the whole thing works across the network by fetching from a second node
that has no cached copy (the cold-lookup → warm-lookup shape of the `mainline` DHT examples).

```
test-freenet/
├── contract/          # the Rust WASM contract (crate-type = cdylib)
│   └── src/lib.rs     # ← the entire contract lives here
├── src/main.rs        # ← the client CLI (uses freenet-stdlib client API)
├── Cargo.toml
└── README.md
```

## Quickstart

Requires a running Freenet node (client API on `ws://127.0.0.1:7509`) and the
`wasm32-unknown-unknown` target.

```bash
cargo run -- build                          # compile the contract WASM
cargo run -- put '{"a":"1"}'                # publish → prints the contract id
cargo run -- get <ID>                        # read state + diagnostics
cargo run -- update <ID> '{"b":"2"}'         # merge upserts
cargo run -- get <ID>                         # read again
cargo run -- peers                           # connected peers (id + ip:port)
cargo run -- diag <ID>                        # node / network / contract diagnostics
```

Global options: `--port <P>` (node to talk to, default `7509`) and
`--reader <P>` (second node used by `prove`, default `7510`).

To get a genuinely independent contract, pass a namespace (it becomes the contract's
`parameters`, which feed into its id): `cargo run -- put '{"a":"1"}' my-app`.

## Show it working in action: `prove`

`cargo run -- prove` creates and updates a contract on **this** node, then fetches it from a
**second node with its own empty data dir** — i.e. a client that has never seen it:

```
STEP 1 — writer node :7509 creates + updates a fresh contract
  contract id  : 7zgyRf8XRoqrTUZxf4eGch5s7xiqKExWj49A4imzLHMV
  update sent  : {"proof":"updated over the network","n":"1"}
STEP 2 — a FRESH reader node :7510 (empty data dir) fetches it
  cold GET     : 2261 ms  — fetched over the network (no local copy)
  state        : {"n":"1","proof":"updated over the network"}
  reader ring (peers it fetched over):
    - iK66rzXzGjDHg4DF   4.18.163.172:58924
    - i4QWRJcwgtBxtQf6   5.9.111.215:31337
    ...
STEP 3 — same reader fetches again: now it's a local cache hit
  hot GET      : 0 ms  — served from the reader's local cache
  state matches: yes
```

`prove` starts the second node for you (`start-reader` / `stop-reader` do it manually).
The reader's data lives in `./.freenet-reader`; delete that directory for a pristine reader.

## “Is anyone else actually hosting my contract?”

`diag` shows `subscribers: N`, but **subscribing ≠ hosting**. A `PUT` replicates the contract
to the peers the DHT picks nearest its key, and a peer that never saw it can pull it back.
`prove` demonstrates exactly that: a fresh node with an empty cache fetches the state over the
wire (cold), then serves it locally (hot). So yes — it lives on the network, not just on your
node.

## How the contract works

State is a JSON object `{"key": "value", ...}`. The four `ContractInterface` methods:

| method | behaviour |
|---|---|
| `validate_state` | valid iff it parses as a JSON map |
| `update_state`  | merges a JSON delta (upserts) into the state (handles `State` / `Delta` / `StateAndDelta`) |
| `summarize_state` | returns `{key: blake3(value)}` — small fingerprints so peers can detect **changed** values |
| `get_state_delta` | ships keys a peer is missing **or** whose fingerprint differs (empty ⇒ "already in sync") |

The update is an idempotent, commutative merge (last-writer-wins per key), which is what
Freenet's state sync requires.

## What the client does (in `src/main.rs`)

- Connects to `ws://127.0.0.1:<port>/v1/contract/command?encodingProtocol=native` and drives
  `WebApi` from `freenet_stdlib::client_api`.
- **PUT**: wraps the compiled raw WASM (`ContractCode::from(bytes)` →
  `WrappedContract` → `ContractContainer`) and sends `ContractRequest::Put`.
- **GET**: sends `ContractRequest::Get`; a GET response also yields the full `ContractKey`.
- **UPDATE**: resolves the full key with a GET (the wire form needs instance id + code hash),
  then sends `ContractRequest::Update { data: UpdateData::Delta(..) }`.
- **Diagnostics**: `NodeQuery::NodeDiagnostics` / `ConnectedPeers` for node identity, the
  connected-peer table (with IPs), and per-contract subscriber info.

## Notes / gotchas

- Contract id = `hash(code + parameters)`. Same code + params ⇒ same id (state merges). Use a
  namespace for a fresh instance.
- For **updates to existing keys** to propagate, `summarize_state` must fingerprint values
  (not just list keys); otherwise peers think they're in sync and keep stale values.
- The node's client API doesn't report the single peer that served a successful GET, so
  `prove` lists the reader's ring (the peers it fetched over) and the writer's diagnostics
  rather than naming one responder.
- `contract/` is a separate crate (excluded from the top-level workspace); the client builds
  it with `cargo build --target wasm32-unknown-unknown` when you `put`/`prove`.
- An old `fdev` (0.3.88) on `PATH` is unrelated here — nothing in this project calls `fdev`.
