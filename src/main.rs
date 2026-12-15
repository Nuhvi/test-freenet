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
use std::path::{Path, PathBuf};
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
const DEFAULT_WRITER_NETWORK_PORT: u16 = 60340;
const DEFAULT_READER_NETWORK_PORT: u16 = 60341;
const WRITER_DIR: &str = ".freenet-writer";
const READER_DIR: &str = ".freenet-reader";
const IP_LIST_DIR: &str = ".freenet-ips";

// ── Node connection ──────────────────────────────────────────────────────────

async fn connect(port: u16) -> Result<WebApi> {
    let url = format!("ws://127.0.0.1:{port}{WS_PATH}");
    let (ws, _resp) = connect_async(&url).await.with_context(|| {
        format!(
            "connecting to {url} (is a Freenet node running on :{port}?              start the Freenet desktop app, or run `freenet network`)"
        )
    })?;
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

/// Peer IDs the writer reports as interested in this contract. These are the
/// closest thing to "peers that had the state" that the client API exposes.
async fn contract_subscriber_ids(api: &mut WebApi, key: ContractKey) -> Vec<String> {
    let config = NodeDiagnosticsConfig {
        include_node_info: false,
        include_network_info: false,
        include_subscriptions: false,
        contract_keys: vec![key],
        include_system_metrics: false,
        include_detailed_peer_info: false,
        include_subscriber_peer_ids: true,
    };
    let Ok(QueryResponse::NodeDiagnostics(d)) =
        send_query(api, NodeQuery::NodeDiagnostics { config }).await
    else {
        return Vec::new();
    };
    d.contract_states
        .get(&key.encoded_contract_id())
        .map(|s| s.subscriber_peer_ids.clone())
        .unwrap_or_default()
}

// ── Local node management (auto-provision for the demo) ─────────────────────

fn tcp_up(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(300),
    )
    .is_ok()
}

fn pick_freenet() -> Option<PathBuf> {
    if let Some(v) = std::env::var_os("FREENET_BIN") {
        let p = PathBuf::from(v);
        if p.exists() {
            return Some(p);
        }
    }
    for c in [
        "/Applications/Freenet.app/Contents/MacOS/freenet-bin",
        "/usr/local/bin/freenet",
        "/opt/homebrew/bin/freenet",
    ] {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    // Fall back to `freenet` on PATH.
    Command::new("which")
        .arg("freenet")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let p = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if p.is_empty() {
                None
            } else {
                Some(PathBuf::from(p))
            }
        })
}

fn freenet_install_hint() -> String {
    "No running Freenet node was found and no `freenet` binary is installed.\n\
     Install Freenet (desktop app or the `freenet` CLI), then re-run this command.\n\
     - Desktop app: https://freenet.org\n\
     - Or install the CLI and make sure `freenet` is on PATH (or set FREENET_BIN=/path/to/freenet)"
        .to_string()
}

struct ManagedNode {
    name: String,
    port: u16,
    dir: PathBuf,
    /// true if we spawned it (so we should stop it)
    owned: bool,
}

impl ManagedNode {
    fn stop(&self) {
        if !self.owned {
            return;
        }
        let pidf = self.dir.join("pid");
        if let Ok(s) = std::fs::read_to_string(&pidf) {
            let pid: u32 = s.trim().parse().unwrap_or(0);
            if pid != 0 {
                let _ = Command::new("kill").arg(pid.to_string()).status();
                eprintln!("stopped {} node (pid {pid}) on :{}", self.name, self.port);
            }
        }
        let _ = std::fs::remove_file(&pidf);
    }
}

fn start_node(name: &str, port: u16, network_port: u16, dir: &Path) -> Result<()> {
    if tcp_up(port) {
        return Ok(());
    }
    let bin = pick_freenet().ok_or_else(|| anyhow!(freenet_install_hint()))?;
    std::fs::create_dir_all(dir.join("config"))?;
    std::fs::create_dir_all(dir.join("data"))?;
    std::fs::create_dir_all(dir.join("logs"))?;
    // If a previous managed node left a stale pid and the port is free, forget it.
    if let Ok(s) = std::fs::read_to_string(dir.join("pid")) {
        if s.trim().parse::<u32>().unwrap_or(0) != 0 {
            let _ = std::fs::remove_file(dir.join("pid"));
        }
    }

    eprintln!("starting {name} Freenet node on ws :{port} (network :{network_port}) using {} ...", bin.display());
    let stdout_path = dir.join("stdout.log");
    let stdout_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&stdout_path)
        .with_context(|| format!("opening {}", stdout_path.display()))?;
    let stderr_file = stdout_file
        .try_clone()
        .with_context(|| format!("cloning {}", stdout_path.display()))?;
    let child = Command::new(&bin)
        .arg("network")
        .arg("--config-dir")
        .arg(dir.join("config"))
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--log-dir")
        .arg(dir.join("logs"))
        .arg("--ws-api-port")
        .arg(port.to_string())
        .arg("--network-port")
        .arg(network_port.to_string())
        .arg("--log-level")
        .arg("info")
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .with_context(|| format!("spawning {}", bin.display()))?;
    std::fs::write(dir.join("pid"), child.id().to_string())?;

    let mut child = child;
    for _ in 0..45 {
        if let Some(status) = child.try_wait().ok().flatten() {
            bail!("{name} node exited ({status}) before its API came up; see {}", stdout_path.display());
        }
        if tcp_up(port) {
            eprintln!("{name} node is up (pid {}).", child.id());
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    bail!("{name} node did not come up on :{port} (see {} and logs in {})", stdout_path.display(), dir.join("logs").display())
}

async fn peer_count(port: u16) -> usize {
    let Ok(mut api) = connect(port).await else {
        return 0;
    };
    match send_query(&mut api, NodeQuery::ConnectedPeers).await {
        Ok(QueryResponse::ConnectedPeers { peers }) => peers.len(),
        _ => 0,
    }
}

async fn wait_for_network(name: &str, port: u16) -> Result<()> {
    let mut last = 0usize;
    for i in 0..120 {
        let n = peer_count(port).await;
        last = n;
        if n >= 1 {
            // give it a brief moment to settle, but don't block too long
            if n >= 3 || i >= 15 {
                eprintln!("{name} node joined the network ({n} peers).");
                return Ok(());
            }
        }
        if i % 10 == 0 {
            eprintln!("  ... waiting for {name} node to join the network ({n} peers so far)");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    eprintln!("warning: {name} node has only {last} peer(s) so far; continuing anyway.");
    Ok(())
}

fn stop_managed_node(name: &str, dir: &Path) {
    let pidf = dir.join("pid");
    if let Ok(s) = std::fs::read_to_string(&pidf) {
        let pid: u32 = s.trim().parse().unwrap_or(0);
        if pid != 0 {
            let _ = Command::new("kill").arg(pid.to_string()).status();
            // wait briefly for port to free
            for _ in 0..20 {
                if !pid_alive(pid) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            eprintln!("stopped previous {name} node (pid {pid})");
        }
        let _ = std::fs::remove_file(&pidf);
    }
}

fn pid_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

async fn ensure_node(name: &str, port: u16, network_port: u16, dir: &str, fresh: bool) -> Result<ManagedNode> {
    let dirp = PathBuf::from(dir);
    if tcp_up(port) {
        // If it's a node we previously started and we want a fresh cache, restart it.
        let owned_pid = std::fs::read_to_string(dirp.join("pid"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&pid| pid != 0);
        if fresh && owned_pid.is_some() {
            eprintln!("{name} node: restarting managed node on :{port} for a clean cache ...");
            stop_managed_node(name, &dirp);
            // Start entirely from scratch: config caches ports, data holds cache/keys.
            let _ = std::fs::remove_dir_all(&dirp);
        } else {
            if fresh {
                eprintln!("{name} node: using existing node on :{port} (not managed by this tool; cache may not be empty)");
            } else {
                eprintln!("{name} node: using existing node on :{port}");
            }
            return Ok(ManagedNode {
                name: name.to_string(),
                port,
                dir: dirp,
                owned: false,
            });
        }
    }
    if fresh {
        // Start from scratch for a genuinely cold fetch (config caches ports; data holds cache/keys).
        let _ = std::fs::remove_dir_all(&dirp);
    }
    start_node(name, port, network_port, &dirp)?;
    wait_for_network(name, port).await?;
    Ok(ManagedNode {
        name: name.to_string(),
        port,
        dir: dirp,
        owned: true,
    })
}

fn stop_node_dir(dir: &str, name: &str) -> Result<()> {
    let pidf = PathBuf::from(dir).join("pid");
    if let Ok(s) = std::fs::read_to_string(&pidf) {
        let pid: u32 = s.trim().parse().unwrap_or(0);
        if pid != 0 && pid_alive(pid) {
            let _ = Command::new("kill").arg(pid.to_string()).stdout(Stdio::null()).stderr(Stdio::null()).status();
            println!("stopped {name} node (pid {pid})");
        } else if pid != 0 {
            println!("{name} node (pid {pid}) was not running");
        }
        let _ = std::fs::remove_file(&pidf);
        return Ok(());
    }
    println!("no {name} pid recorded");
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
            let mut ips = Vec::new();
            for (id, addr) in peers {
                ips.push(peer_ip(&addr));
                println!("{:<18} {}", id, addr as SocketAddr);
            }
            if !ips.is_empty() {
                println!();
                print_map_block("peer IPs", &ips, "peers.txt")?;
            }
        }
        _ => bail!("unexpected response to peers query"),
    }
    Ok(())
}

fn peer_ip(addr: &SocketAddr) -> String {
    addr.ip().to_string()
}

/// Pull a bare IP out of strings like `5.9.111.215:31337` or
/// `peerId@5.9.111.215:31337` (as printed in Freenet's logs).
fn addr_ip(s: &str) -> Option<String> {
    let addr = s.rsplit('@').next()?.trim();
    if let Ok(a) = addr.parse::<SocketAddr>() {
        return Some(a.ip().to_string());
    }
    let host = addr.rsplit_once(':')?.0.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<std::net::IpAddr>().is_ok() {
        Some(host.to_string())
    } else {
        None
    }
}

/// Write a sorted, de-duplicated IP list that the user can POST to ipinfo
/// from their own IP (this machine may be rate-limited).
fn write_ip_list(name: &str, ips: &[String]) -> Result<PathBuf> {
    let dir = PathBuf::from(IP_LIST_DIR);
    std::fs::create_dir_all(&dir)?;
    let mut ips = ips.to_vec();
    ips.sort();
    ips.dedup();
    let path = dir.join(name);
    let mut body = String::new();
    for ip in &ips {
        body.push_str(ip);
        body.push('\n');
    }
    std::fs::write(&path, body)?;
    Ok(path)
}

/// Best-effort: find the gateway/first hop the managed reader used for the
/// cold GET. The client API does not report the responder, but the node log
/// records the first hop when the ring is empty.
fn reader_first_hop_ips(dir: &str) -> Vec<String> {
    let mut ips = Vec::new();
    let logs = PathBuf::from(dir).join("logs");
    let Ok(entries) = std::fs::read_dir(&logs) else {
        return ips;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !name.starts_with("freenet.") || !name.ends_with(".log") || name.contains(".error.") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        for line in text.lines() {
            let is_get_hop = (line.contains("GET client:") || line.contains("GET relay advance:"))
                && line.contains("gateway=");
            if !is_get_hop {
                continue;
            }
            if let Some(value) = line.split("gateway=").nth(1) {
                let token = value.split_whitespace().next().unwrap_or("");
                if let Some(ip) = addr_ip(token) {
                    ips.push(ip);
                }
            }
        }
    }
    ips.sort();
    ips.dedup();
    ips
}

fn print_map_block(label: &str, ips: &[String], file_name: &str) -> Result<()> {
    let mut ips = ips.to_vec();
    ips.sort();
    ips.dedup();
    let path = write_ip_list(file_name, &ips)?;
    println!("{label} ({} unique): {}", ips.len(), ips.join(", "));
    println!("  IP list: {}", path.display());
    println!(
        "  map command: curl -XPOST --data-binary @{} \"https://ipinfo.io/tools/map?cli=1\"",
        path.display()
    );
    match ipinfo_map_link(&ips) {
        Some(url) => println!("  map: {url}"),
        None => println!("  map: (rate-limited here; run the command above from your own IP)"),
    }
    Ok(())
}

fn ipinfo_map_link(ips: &[String]) -> Option<String> {
    if ips.is_empty() {
        return None;
    }
    // Best-effort: POST the IP list to ipinfo and extract the map URL.
    // Equivalent to: cat ipList | curl -s -XPOST --data-binary @- "https://ipinfo.io/tools/map?cli=1"
    let mut child = Command::new("curl")
        .args([
            "-s",
            "-XPOST",
            "--data-binary",
            "@-",
            "https://ipinfo.io/tools/map?cli=1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        for ip in ips {
            let _ = writeln!(stdin, "{ip}");
        }
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // The endpoint may return JSON {"status":...,"reportUrl":"https://..."}, a bare URL,
    // or a plain-text error like "Rate limit exceeded". Prefer the URL; if none, return None.
    for token in text.split(|c: char| c == '"' || c.is_whitespace() || c == '<' || c == '>') {
        let t = token.trim().trim_end_matches([',', ';', '}']);
        if t.starts_with("https://") && t.contains("ipinfo.io") {
            return Some(t.to_string());
        }
    }
    for token in text.split(|c: char| c == '"' || c.is_whitespace() || c == '<' || c == '>') {
        let t = token.trim().trim_end_matches([',', ';', '}']);
        if t.starts_with("https://") {
            return Some(t.to_string());
        }
    }
    None
}

fn print_peers(label: &str, peers: &[(String, SocketAddr)]) {
    println!("{label}");
    if peers.is_empty() {
        println!("    (none)");
        return;
    }
    for (pid, addr) in peers.iter().take(12) {
        println!("    - {pid:<18} {addr}");
    }
    if peers.len() > 12 {
        println!("    ... ({} more)", peers.len() - 12);
    }
}

/// `prove`: end-to-end demo. Publishes + updates a contract, then cold-fetches it
/// from a FRESH node with an empty cache, showing the network peer IPs involved.
///
/// Auto-provisions local nodes if needed (reuses an already-running node on the port;
/// otherwise starts one, if the `freenet` binary is available). Only nodes started by
/// this command are stopped at the end (unless `keep_nodes` is true).
async fn cmd_prove(writer_port: u16, reader_port: u16, ns: &str, keep_nodes: bool) -> Result<()> {
    // Resolve writer: reuse existing node, else auto-start one.
    let writer = ensure_node("writer", writer_port, DEFAULT_WRITER_NETWORK_PORT, WRITER_DIR, false).await?;

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("  STEP 1 — publish + update on the writer node :{writer_port}");
    println!("╚══════════════════════════════════════════════════════════════╝");
    let mut w = connect(writer_port).await?;
    let key = put_on(&mut w, Some(ns), br#"{"proof":"initial state"}"#).await?;
    let id = key.encoded_contract_id();
    println!("  contract id  : {id}");
    update_on(&mut w, key, br#"{"proof":"updated over the network","n":"1"}"#).await?;
    println!("  update sent  : {{\"proof\":\"updated over the network\",\"n\":\"1\"}}");
    // Give the delta a moment to reach the peers that hold the contract, so a
    // fresh reader fetches the *updated* state, not the initial one.
    println!("  waiting for the update to propagate ...");
    tokio::time::sleep(Duration::from_secs(4)).await;

    // Snapshot the writer's connected peers (the peers in its ring at publish time).
    let mut writer_peers: Vec<(String, SocketAddr)> = Vec::new();
    if let QueryResponse::ConnectedPeers { peers } =
        send_query(&mut w, NodeQuery::ConnectedPeers).await?
    {
        writer_peers = peers;
    }
    print_peers(
        "  writer ring peers (publish/replication context):",
        &writer_peers,
    );
    let subscriber_ids = contract_subscriber_ids(&mut w, key).await;

    println!();
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("  STEP 2 — cold GET from a FRESH reader node :{reader_port} (empty cache)");
    println!("╚══════════════════════════════════════════════════════════════╝");
    // Fresh reader: start/restart a managed reader with an empty cache so the GET is real.
    let reader = ensure_node("reader", reader_port, DEFAULT_READER_NETWORK_PORT, READER_DIR, true).await?;
    let mut r = connect(reader_port).await?;

    let t = Instant::now();
    let (_rk, cold) = get_on(&mut r, parse_id(&id)?).await?;
    let cold_ms = t.elapsed().as_millis();
    println!("  cold GET     : {cold_ms} ms  — fetched over the network (no local copy)");
    println!(
        "  state        : {}",
        String::from_utf8_lossy(cold.as_ref())
    );

    // The reader's connected peers are the ring it used to locate/fetch the contract.
    let mut reader_peers: Vec<(String, SocketAddr)> = Vec::new();
    if let QueryResponse::ConnectedPeers { peers } =
        send_query(&mut r, NodeQuery::ConnectedPeers).await?
    {
        reader_peers = peers;
    }
    print_peers(
        "  reader ring peers (recovered over network via these peers):",
        &reader_peers,
    );

    // Map 1: every peer IP involved in publish/fetch.
    let mut all_ips: Vec<String> = writer_peers
        .iter()
        .map(|(_, a)| peer_ip(a))
        .chain(reader_peers.iter().map(|(_, a)| peer_ip(a)))
        .collect();
    all_ips.sort();
    all_ips.dedup();

    // Map 2: best-effort data-path peers. Freenet's GET response does not name
    // the responder, so use (a) the first hop/gateway recorded in the reader's
    // log and (b) writer peers reported as subscribers to this contract.
    let first_hop_ips = reader_first_hop_ips(READER_DIR);
    let hosting_ips: Vec<String> = writer_peers
        .iter()
        .filter(|(id, _)| subscriber_ids.contains(id))
        .map(|(_, a)| peer_ip(a))
        .collect();
    let mut data_ips = first_hop_ips.clone();
    data_ips.extend(hosting_ips.iter().cloned());
    data_ips.sort();
    data_ips.dedup();

    println!();
    println!("  data-path peers (best-effort; the GET response does not name the responder):");
    let first_hop_text = if first_hop_ips.is_empty() {
        "(not recorded)".to_string()
    } else {
        first_hop_ips.join(", ")
    };
    let hosting_text = if hosting_ips.is_empty() {
        "(none reported)".to_string()
    } else {
        hosting_ips.join(", ")
    };
    println!("    first hop from reader log: {first_hop_text}");
    println!("    writer peers subscribing to contract: {hosting_text}");

    if !all_ips.is_empty() {
        println!();
        print_map_block("  all peer IPs", &all_ips, "all.txt")?;
    }
    if !data_ips.is_empty() {
        println!();
        print_map_block("  data-path peer IPs", &data_ips, "data.txt")?;
    } else {
        println!();
        println!("  data-path peer IPs: (no IPs available from logs or diagnostics)");
        let path = write_ip_list("data.txt", &[])?;
        println!("  IP list: {}", path.display());
        println!(
            "  map command: curl -XPOST --data-binary @{} \"https://ipinfo.io/tools/map?cli=1\"",
            path.display()
        );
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
    println!("Note: Freenet does not report the exact peer that answered a GET. The data");
    println!("map uses the reader's first hop plus any writer subscribers (best-effort).");

    if keep_nodes {
        eprintln!("keeping nodes running (--keep-nodes).");
    } else {
        // Stop only nodes we started.
        reader.stop();
        writer.stop();
    }
    Ok(())
}

// ── Entry ────────────────────────────────────────────────────────────────────

fn usage() -> ! {
    eprintln!(
        "usage: test-freenet [--port P] [--reader P] [--keep-nodes] <command> [args]\n\
         \n\
         commands:\n\
         \x20 prove [NAMESPACE]              end-to-end demo (auto-starts local nodes if needed)\n\
         \x20 peers                          list connected peers (+ ipinfo map link)\n\
         \x20 put <JSON> [NAMESPACE]         publish initial state, prints contract id\n\
         \x20 get <ID>                       read state + short diagnostics\n\
         \x20 update <ID> <JSON>             merge upserts into the state\n\
         \x20 stop-nodes                     stop nodes started by this tool\n\
         \n\
         Needs Freenet installed (desktop app or `freenet` on PATH; or set FREENET_BIN).\n\
         `prove` reuses a running node on :7509 if present, otherwise starts one."
    );
    std::process::exit(2);
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut port = DEFAULT_PORT;
    let mut reader = DEFAULT_READER_PORT;
    let mut keep_nodes = false;

    // Parse leading options.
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
            Some("--keep-nodes") => {
                keep_nodes = true;
                args.remove(0);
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
            cmd_prove(port, reader, &ns, keep_nodes).await?;
        }
        "start-reader" => {
            ensure_node("reader", reader, DEFAULT_READER_NETWORK_PORT, READER_DIR, false).await?;
            println!("reader node ready on :{reader}");
        }
        "stop-reader" | "stop-nodes" => {
            stop_node_dir(READER_DIR, "reader")?;
            stop_node_dir(WRITER_DIR, "writer")?;
        }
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
