# test-freenet

A tiny Rust/WASM Freenet contract plus a client that proves it can be published, updated, and fetched from the real network.

## Run the demo

1. Install Freenet (desktop app or `freenet` CLI).

```bash
rustup target add wasm32-unknown-unknown
cargo run -- prove
```

That's it. `prove` reuses a running node if one exists, otherwise it starts and stops local nodes for you. It publishes a fresh contract, updates it, cold-fetches it from a second node with an empty cache, then fetches again from local cache.

It prints the peer IDs/IPs and writes two IP lists: `.freenet-ips/all.txt` (all peers) and `.freenet-ips/data.txt` (best-effort data path). If ipinfo rate-limits this machine, generate the maps from your own IP:

```bash
curl -XPOST --data-binary @.freenet-ips/all.txt  "https://ipinfo.io/tools/map?cli=1"
curl -XPOST --data-binary @.freenet-ips/data.txt "https://ipinfo.io/tools/map?cli=1"
```

Use `--keep-nodes` to leave auto-started nodes running; `cargo run -- stop-nodes` stops them.

## Other commands

```bash
cargo run -- peers                # connected peers + map link
cargo run -- put '{"a":"1"}' ns   # publish (prints contract id)
cargo run -- get <ID>             # read + diagnostics
cargo run -- update <ID> '{"b":"2"}'
```

`--port` selects a different node API port (default 7509). `FREENET_BIN=/path/to/freenet` overrides binary discovery.
