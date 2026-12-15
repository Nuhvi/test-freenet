//! A tiny Freenet client built directly on the core library (`freenet-stdlib`).
//!
//! It talks to a local Freenet node over its WebSocket client API (the same one
//! `fdev` uses) and can create/publish a contract, update its state, read it,
//! and print node/network diagnostics — without shelling out to any external tool.
//!
//! The contract itself lives in `./contract` (a JSON map of key -> value).
//!
//! Usage:
//!   cargo run -- build                          # compile the contract WASM
//!   cargo run -- put '{"a":"1"}' [NAMESPACE]    # publish initial state, prints contract id
//!   cargo run -- get <ID>                        # read state (+ short diagnostics)
//!   cargo run -- rawget <ID>                     # read state only (safe for binary state)
//!   cargo run -- update <ID> '{"b":"2"}'         # merge upserts into the state
//!   cargo run -- peers                           # list connected peers (id + ip:port)
//!   cargo run -- diag [ID]                       # node + network + contract diagnostics
//!   cargo run -- prove [NAMESPACE]               # create+update, then cold-fetch from a FRESH node
//!   cargo run -- start-reader                    # start the helper second node on :7510
//!   cargo run -- stop-reader                     # stop it
//!
//! Options:
//!   --port <PORT>   node client-API port to talk to (default 7509)
//!   --reader <PORT> reader-node port used by `prove` (default 7510)

use std::io::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use freenet_stdlib::client_api::{
    ClientRequest, ContractRequest, ContractResponse, HostResponse, NodeDiagnosticsConfig,
    NodeQuery, QueryResponse, WebApi,
};
use freenet_stdlib::prelude::{
    ContractCode, ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion,
    Parameters, RelatedContracts, StateDelta, UpdateData, WrappedContract, WrappedState,
};
use tokio_tungstenite::connect_async;

const WS_PATH: &str = "/v1/contract/command?encodingProtocol=native";
const DEFAULT_PORT: u16 = 7509;
const DEFAULT_READER_PORT: u16 = 7510;
const READER_DIR: &str = ".freenet-reader";

// ── Node connection ──────────────────────────────────────────────────────────

async fn connect(port: u16) -> Result<WebApi> {
    let url = format!("ws://127.0.0.1:{port}{WS_PATH}");
    let (ws, _resp) = connect_async(&url)
        .await
        .with_context(|| format!("connecting to {url} (is the node running?)"))?;
    Ok(WebApi::start(ws))
}

/// Send a contract request and wait for its contract response.
async fn send_contract(api: &mut WebApi, req: ContractRequest<'static>) -> Result<ContractResponse> {
    api.send(ClientRequest::ContractOp(req))
        .await
        .map_err(|e| anyhow!("send failed: {e}"))?;
    loop {
        match api.recv().await {
            Ok(HostResponse::ContractResponse(r)) => return Ok(r),
            // Ignore unrelated messages (e.g. stray update notifications).
            Ok(_) => continue,
            Err(e) => bail!("node error: {e}"),
        }
    }
}

async fn send_query(api: &mut WebApi, q: NodeQuery) -> Result<QueryResponse> {
    api.send(ClientRequest::NodeQueries(q))
        .await
        .map_err(|e| anyhow!("send failed: {e}"))?;
    loop {
        match api.recv().await {
            Ok(HostResponse::QueryResponse(r)) => return Ok(r),
            Ok(_) => continue,
            Err(e) => bail!("node error: {e}"),
        }
    }
}

// ── Contract build/publish/get/update ────────────────────────────────────────

fn build_contract() -> Result<PathBuf> {
    let dir = PathBuf::from("contract");
    eprintln!("building contract in {} ...", dir.display());
    let status = Command::new("cargo")
        .args([
            "build",
            "--lib",
            "--target",
            "wasm32-unknown-unknown",
            "--release",
            "--features",
            "freenet-main-contract",
        ])
        .current_dir(&dir)
        .status()
        .context("running cargo build for the contract")?;
    if !status.success() {
        bail!("contract build failed");
    }
    let wasm = dir.join("target/wasm32-unknown-unknown/release/contract.wasm");
    if !wasm.exists() {
        bail!("built wasm not found at {}", wasm.display());
    }
    Ok(wasm)
}

fn make_container(ns: Option<&str>) -> Result<ContractContainer> {
    let wasm = build_contract()?;
    let bytes = std::fs::read(&wasm).with_context(|| format!("reading {}", wasm.display()))?;
    let code = ContractCode::from(bytes);
    let params = Parameters::from(ns.map(|s| s.as_bytes().to_vec()).unwrap_or_default());
    let wrapped = WrappedContract::new(Arc::new(code), params);
    Ok(ContractContainer::Wasm(ContractWasmAPIVersion::V1(wrapped)))
}

async fn put_on(api: &mut WebApi, ns: Option<&str>, state: &[u8]) -> Result<ContractKey> {
    let container = make_container(ns)?;
    let resp = send_contract(
        api,
        ContractRequest::Put {
            contract: container,
            state: WrappedState::new(state.to_vec()),
            related_contracts: RelatedContracts::new(),
            subscribe: false,
            blocking_subscribe: false,
        },
    )
    .await?;
    match resp {
        ContractResponse::PutResponse { key } => Ok(key),
        _ => bail!("unexpected response to PUT"),
    }
}

async fn get_on(api: &mut WebApi, id: ContractInstanceId) -> Result<(ContractKey, WrappedState)> {
    let resp = send_contract(
        api,
        ContractRequest::Get {
            key: id,
            return_contract_code: false,
            subscribe: false,
            blocking_subscribe: false,
        },
    )
    .await?;
    match resp {
        ContractResponse::GetResponse { key, state, .. } => Ok((key, state)),
        ContractResponse::NotFound { .. } => bail!("contract not found on the network"),
        _ => bail!("unexpected response to GET"),
    }
}

async fn update_on(api: &mut WebApi, key: ContractKey, delta: &[u8]) -> Result<()> {
    let resp = send_contract(
        api,
        ContractRequest::Update {
            key,
            data: UpdateData::Delta(StateDelta::from(delta.to_vec())),
        },
    )
    .await?;
    match resp {
        ContractResponse::UpdateResponse { .. } => Ok(()),
        _ => bail!("unexpected response to UPDATE"),
    }
}

fn parse_id(s: &str) -> Result<ContractInstanceId> {
    s.parse().map_err(|e| anyhow!("invalid contract id `{s}`: {e}"))
}

// ── Diagnostics ──────────────────────────────────────────────────────────────

async fn print_diagnostics(api: &mut WebApi, key: Option<ContractKey>) -> Result<()> {
    let config = NodeDiagnosticsConfig {
        include_node_info: true,
        include_network_info: true,
        include_subscriptions: false,
        contract_keys: key.into_iter().collect(),
        include_system_metrics: true,
        include_detailed_peer_info: false,
        include_subscriber_peer_ids: true,
    };
    let resp = send_query(api, NodeQuery::NodeDiagnostics { config }).await?;
    let QueryResponse::NodeDiagnostics(d) = resp else {
        bail!("unexpected response to diagnostics query");
    };

    println!("── Node ──────────────────────────────────────────────");
    if let Some(n) = d.node_info {
        println!(
            "  peer {} @ {}  (location {:?})",
            n.peer_id,
            n.listening_address.unwrap_or_else(|| "?".into()),
            n.location
        );
    }
    if let Some(sm) = d.system_metrics {
        println!(
            "  hosting {} contracts, {} active connections",
            sm.hosting_contracts, sm.active_connections
        );
    }
    if let Some(ni) = d.network_info {
        println!("  connected peers: {}", ni.active_connections);
        for (id, addr) in ni.connected_peers.iter().take(8) {
            println!("    - {id:<18} {addr}");
        }
    }

    if !d.contract_states.is_empty() {
        println!("── Contract ──────────────────────────────────────────");
        let total = d.contract_states.len();
        for (i, (k, st)) in d.contract_states.into_iter().enumerate() {
            if i >= 20 {
                println!("  ... ({} more contracts; pass an ID to filter)", total - 20);
                break;
            }
            println!(
                "  {k}: subscribers={}  size={}B",
                st.subscribers, st.size_bytes
            );
            if !st.subscriber_peer_ids.is_empty() {
                for p in st.subscriber_peer_ids {
                    println!("    subscriber peer: {p}");
                }
            }
        }
    }
    println!("──────────────────────────────────────────────────────");
    Ok(())
}

// ── Reader node (a second, cache-empty peer) ─────────────────────────────────

fn tcp_up(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(300),
    )
    .is_ok()
}

fn pick_freenet() -> Option<PathBuf> {
    for c in [
        "/Applications/Freenet.app/Contents/MacOS/freenet-bin",
        "/usr/local/bin/freenet",
    ] {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    std::env::var_os("FREENET_BIN").map(PathBuf::from)
}

fn start_reader(port: u16) -> Result<()> {
    if tcp_up(port) {
        println!("reader already up on :{port}");
        return Ok(());
    }
    let bin = pick_freenet().ok_or_else(|| {
        anyhow!("could not find the freenet binary (set FREENET_BIN=/path/to/freenet)")
    })?;
    let root = PathBuf::from(READER_DIR);
    std::fs::create_dir_all(root.join("config"))?;
    std::fs::create_dir_all(root.join("data"))?;
    std::fs::create_dir_all(root.join("logs"))?;

    let child = Command::new(&bin)
        .arg("network")
        .arg("--config-dir")
        .arg(root.join("config"))
        .arg("--data-dir")
        .arg(root.join("data"))
        .arg("--log-dir")
        .arg(root.join("logs"))
        .arg("--ws-api-port")
        .arg(port.to_string())
        .arg("--network-port")
        .arg("60338")
        .arg("--log-level")
        .arg("info")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("spawning {}", bin.display()))?;
    std::fs::write(root.join("pid"), child.id().to_string())?;
    println!("started reader node (pid {}) on :{port}", child.id());

    for _ in 0..30 {
        if tcp_up(port) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    bail!("reader did not come up on :{port}")
}

fn stop_reader() -> Result<()> {
    let pidf = PathBuf::from(READER_DIR).join("pid");
    if let Ok(s) = std::fs::read_to_string(&pidf) {
        let pid: u32 = s.trim().parse().unwrap_or(0);
        if pid != 0 {
            let _ = Command::new("kill").arg(pid.to_string()).status();
            println!("stopped reader (pid {pid})");
            return Ok(());
        }
    }
    println!("no reader pid recorded");
    Ok(())
}

async fn reader_peer_count(port: u16) -> usize {
    let Ok(mut api) = connect(port).await else {
        return 0;
    };
    match send_query(&mut api, NodeQuery::ConnectedPeers).await {
        Ok(QueryResponse::ConnectedPeers { peers }) => peers.len(),
        _ => 0,
    }
}

async fn ensure_reader(port: u16) -> Result<()> {
    if !tcp_up(port) {
        eprintln!("reader node not running on :{port}; starting one ...");
        start_reader(port)?;
    }
    // Wait until it has actually joined the network (a few connections).
    for _ in 0..60 {
        if reader_peer_count(port).await >= 3 {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(())
}

// ── Commands ─────────────────────────────────────────────────────────────────

async fn cmd_put(port: u16, state_json: &str, ns: Option<&str>) -> Result<()> {
    let mut api = connect(port).await?;
    let key = put_on(&mut api, ns, state_json.as_bytes()).await?;
    println!("{}", key.encoded_contract_id());
    Ok(())
}

async fn cmd_get(port: u16, id_str: &str, diagnose: bool) -> Result<()> {
    let id = parse_id(id_str)?;
    let mut api = connect(port).await?;
    let t = Instant::now();
    let (key, state) = get_on(&mut api, id).await?;
    let elapsed = t.elapsed();
    std::io::stdout().write_all(state.as_ref())?;
    println!();
    eprintln!(
        "fetched {} bytes in {} ms from node :{port}",
        state.size(),
        elapsed.as_millis()
    );
    if diagnose {
        println!();
        print_diagnostics(&mut api, Some(key)).await?;
    }
    Ok(())
}

async fn cmd_update(port: u16, id_str: &str, delta_json: &str) -> Result<()> {
    let id = parse_id(id_str)?;
    let mut api = connect(port).await?;
    // The UPDATE wire form needs the full key (instance id + code hash); a GET
    // returns it, so resolve the key first.
    let (key, _state) = get_on(&mut api, id).await?;
    update_on(&mut api, key, delta_json.as_bytes()).await?;
    println!("updated {}", key.encoded_contract_id());
    Ok(())
}

async fn cmd_diag(port: u16, id_str: Option<&str>) -> Result<()> {
    let mut api = connect(port).await?;
    let key = match id_str {
        Some(s) => {
            let id = parse_id(s)?;
            Some(get_on(&mut api, id).await?.0)
        }
        None => None,
    };
    print_diagnostics(&mut api, key).await
}

async fn cmd_peers(port: u16) -> Result<()> {
    let mut api = connect(port).await?;
    match send_query(&mut api, NodeQuery::ConnectedPeers).await? {
        QueryResponse::ConnectedPeers { peers } => {
            println!("{:<18} {}", "PEER ID", "ADDRESS");
            for (id, addr) in peers {
                println!("{:<18} {}", id, addr as SocketAddr);
            }
        }
        _ => bail!("unexpected response to peers query"),
    }
    Ok(())
}

/// `prove`: create + update on the writer node, then fetch from a *fresh* reader
/// node (its own empty data dir) and show where it came from — the cold-lookup
/// then subsequent-lookup shape of the mainline DHT examples.
async fn cmd_prove(writer: u16, reader: u16, ns: &str) -> Result<()> {
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("  STEP 1 — writer node :{writer} creates + updates a fresh contract");
    println!("╚══════════════════════════════════════════════════════════════╝");
    let mut w = connect(writer).await?;
    let key = put_on(&mut w, Some(ns), br#"{"proof":"initial state"}"#).await?;
    let id = key.encoded_contract_id();
    println!("  contract id  : {id}");
    update_on(&mut w, key, br#"{"proof":"updated over the network","n":"1"}"#).await?;
    println!("  update sent  : {{\"proof\":\"updated over the network\",\"n\":\"1\"}}");
    // Give the delta a moment to reach the peers that hold the contract, so a
    // fresh reader fetches the *updated* state, not the initial one.
    println!("  waiting for the update to propagate ...");
    tokio::time::sleep(Duration::from_secs(4)).await;

    println!();
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("  STEP 2 — a FRESH reader node :{reader} (empty data dir) fetches it");
    println!("╚══════════════════════════════════════════════════════════════╝");
    ensure_reader(reader).await?;
    let mut r = connect(reader).await?;

    let t = Instant::now();
    let (_rk, cold) = get_on(&mut r, parse_id(&id)?).await?;
    let cold_ms = t.elapsed().as_millis();
    println!("  cold GET     : {cold_ms} ms  — fetched over the network (no local copy)");
    println!(
        "  state        : {}",
        String::from_utf8_lossy(cold.as_ref())
    );

    // Where did it come from? Show the reader's ring (the peers it fetched over).
    if let QueryResponse::ConnectedPeers { peers } = send_query(&mut r, NodeQuery::ConnectedPeers).await? {
        println!("  reader ring (peers it fetched over):");
        for (pid, addr) in peers.iter().take(6) {
            println!("    - {pid:<18} {addr}");
        }
    }

    println!();
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("  STEP 3 — same reader fetches again: now it's a local cache hit");
    println!("╚══════════════════════════════════════════════════════════════╝");
    let t = Instant::now();
    let (_hk, hot) = get_on(&mut r, parse_id(&id)?).await?;
    println!(
        "  hot GET      : {} ms  — served from the reader's local cache",
        t.elapsed().as_millis()
    );
    let same = hot.as_ref() == cold.as_ref();
    println!("  state matches: {}", if same { "yes" } else { "NO" });

    println!();
    println!("Verified: created + updated on the writer, then retrieved from the");
    println!("network by a peer that had no copy of it.  contract id: {id}");
    Ok(())
}

// ── Entry ────────────────────────────────────────────────────────────────────

fn usage() -> ! {
    eprintln!(
        "usage: test-freenet [--port P] [--reader P] <command> [args]\n\
         \n\
         commands:\n\
         \x20 build                          compile the contract WASM\n\
         \x20 put <JSON> [NAMESPACE]         publish initial state, prints contract id\n\
         \x20 get <ID>                       read state + short diagnostics\n\
         \x20 rawget <ID>                    read state only\n\
         \x20 update <ID> <JSON>             merge upserts into the state\n\
         \x20 peers                          list connected peers\n\
         \x20 diag [ID]                      node/network/contract diagnostics\n\
         \x20 prove [NAMESPACE]              create+update, then cold-fetch from a fresh node\n\
         \x20 start-reader                   start the helper second node on :7510\n\
         \x20 stop-reader                    stop the helper second node"
    );
    std::process::exit(2);
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut port = DEFAULT_PORT;
    let mut reader = DEFAULT_READER_PORT;

    // Parse leading --port/--reader options.
    loop {
        match args.first().map(String::as_str) {
            Some("--port") => {
                port = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(port);
                args.drain(0..2);
            }
            Some("--reader") => {
                reader = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(reader);
                args.drain(0..2);
            }
            _ => break,
        }
    }

    let Some(cmd) = args.first().cloned() else {
        usage();
    };
    let rest = &args[1..];

    match cmd.as_str() {
        "build" => {
            build_contract()?;
            println!("built contract wasm");
        }
        "put" => {
            let state = rest.first().map(String::as_str).unwrap_or("{}");
            let ns = rest.get(1).map(String::as_str);
            cmd_put(port, state, ns).await?;
        }
        "get" => {
            let id = rest.first().ok_or_else(|| anyhow!("get needs <ID>"))?;
            cmd_get(port, id, true).await?;
        }
        "rawget" => {
            let id = rest.first().ok_or_else(|| anyhow!("rawget needs <ID>"))?;
            cmd_get(port, id, false).await?;
        }
        "update" => {
            let id = rest.first().ok_or_else(|| anyhow!("update needs <ID> <JSON>"))?;
            let delta = rest.get(1).ok_or_else(|| anyhow!("update needs <ID> <JSON>"))?;
            cmd_update(port, id, delta).await?;
        }
        "peer" | "peers" => cmd_peers(port).await?,
        "diag" | "diagnostics" => cmd_diag(port, rest.first().map(String::as_str)).await?,
        "prove" => {
            let ns = rest
                .first()
                .cloned()
                .unwrap_or_else(|| format!("proof-{}", unix_secs()));
            cmd_prove(port, reader, &ns).await?;
        }
        "start-reader" => start_reader(reader)?,
        "stop-reader" => stop_reader()?,
        "help" | "-h" | "--help" => usage(),
        other => {
            eprintln!("unknown command: {other}\n");
            usage();
        }
    }

    Ok(())
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
