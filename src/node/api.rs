//! Tiny local API: one JSON request per Unix-socket connection. This is only
//! for our own CLI/processes; it is not the Freenet WebSocket API.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::transport::BoxError;

const MAX_REQUEST_BYTES: u64 = 16 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiRequest {
    pub op: String,
    #[serde(default)]
    pub contract: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ApiResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hops: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ApiResponse {
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(message.into()),
            ..Self::default()
        }
    }

    pub fn data(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            ..Self::default()
        }
    }
}

pub struct ApiListener {
    listener: UnixListener,
    pub path: PathBuf,
}

impl ApiListener {
    pub fn bind(data_dir: &Path) -> Result<Self, BoxError> {
        Self::bind_path(&data_dir.join("node.sock"))
    }

    pub fn bind_path(path: &Path) -> Result<Self, BoxError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            if UnixStream::connect(path).is_ok() {
                return Err(
                    format!("another node is already listening on {}", path.display()).into(),
                );
            }
            fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
        })
    }

    pub fn accept_pending(&self) -> Vec<(UnixStream, ApiRequest)> {
        let mut accepted = Vec::new();
        loop {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut line = String::new();
                    let result = BufReader::new(stream.try_clone().unwrap())
                        .take(MAX_REQUEST_BYTES)
                        .read_line(&mut line);
                    match result {
                        Ok(_) => match serde_json::from_str::<ApiRequest>(line.trim()) {
                            Ok(request) => accepted.push((stream, request)),
                            Err(e) => {
                                let _ = write_response(
                                    &mut stream,
                                    &ApiResponse::error(format!("invalid request: {e}")),
                                );
                            }
                        },
                        Err(e) => {
                            let _ = write_response(
                                &mut stream,
                                &ApiResponse::error(format!("read request: {e}")),
                            );
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("node: api accept error: {e}");
                    break;
                }
            }
        }
        accepted
    }
}

pub fn write_response(stream: &mut UnixStream, response: &ApiResponse) -> Result<(), BoxError> {
    let mut text = serde_json::to_string(response)?;
    text.push('\n');
    stream.write_all(text.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn discover_socket() -> Result<PathBuf, BoxError> {
    let mut candidates = Vec::new();
    let default = PathBuf::from(".freenet-node/node.sock");
    if default.exists() {
        candidates.push(default.clone());
    }
    let cwd_socket = PathBuf::from("node.sock");
    if cwd_socket.exists() {
        candidates.push(cwd_socket);
    }
    if let Ok(entries) = fs::read_dir(".") {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|ty| ty.is_dir()) {
                let candidate = entry.path().join("node.sock");
                if candidate.exists() {
                    candidates.push(candidate);
                }
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    match candidates.len() {
        0 => Ok(default),
        1 => Ok(candidates.remove(0)),
        _ => {
            let list = candidates
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "multiple node sockets found ({list}); pass --data-dir DIR or --socket PATH"
            )
            .into())
        }
    }
}

fn resolve_socket(
    explicit_socket: Option<PathBuf>,
    data_dir: Option<&Path>,
) -> Result<PathBuf, BoxError> {
    if let Some(socket) = explicit_socket {
        return Ok(socket);
    }
    if let Some(data_dir) = data_dir {
        return Ok(data_dir.join("node.sock"));
    }
    if let Ok(socket) = std::env::var("FREENET_NODE_SOCKET")
        && !socket.is_empty()
    {
        return Ok(PathBuf::from(socket));
    }
    discover_socket()
}

fn request_node(
    socket: &Path,
    request: &ApiRequest,
    timeout: Duration,
) -> Result<ApiResponse, BoxError> {
    let mut stream =
        UnixStream::connect(socket).map_err(|e| format!("connect {}: {e}", socket.display()))?;
    stream.set_read_timeout(Some(timeout))?;
    let mut bytes = serde_json::to_vec(request)?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    stream.flush()?;
    let mut response_text = String::new();
    stream.read_to_string(&mut response_text)?;
    let response: ApiResponse = serde_json::from_str(response_text.trim())
        .map_err(|e| format!("invalid node response: {e}"))?;
    if !response.ok {
        return Err(response
            .error
            .unwrap_or_else(|| "node request failed".into())
            .into());
    }
    Ok(response)
}

pub fn run_get_client(args: Vec<String>) -> Result<(), BoxError> {
    let mut socket: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut contract = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: test-freenet node get [--socket PATH | --data-dir DIR] <contract-id-base58>"
                );
                println!("  --data-dir DIR  Use DIR/node.sock");
                println!("  --socket PATH   Explicit socket override");
                println!(
                    "  Without either, discovers .freenet-node/node.sock or the only */node.sock"
                );
                return Ok(());
            }
            "--socket" => {
                socket = Some(args.next().ok_or("--socket requires a path")?.into());
            }
            "--data-dir" => {
                data_dir = Some(args.next().ok_or("--data-dir requires a path")?.into());
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown node get option: {other}").into());
            }
            other => {
                if contract.replace(other.to_owned()).is_some() {
                    return Err("node get accepts one contract id".into());
                }
            }
        }
    }
    let contract = contract.ok_or("node get requires a contract id")?;
    let socket = resolve_socket(socket, data_dir.as_deref())?;
    let request = ApiRequest {
        op: "get".into(),
        contract,
        limit: None,
    };
    let response = request_node(&socket, &request, Duration::from_secs(25))?;
    let found = response.found.unwrap_or(false);
    let hops = response
        .hops
        .map(|h| format!(" hops={h}"))
        .unwrap_or_default();
    let key = response
        .key
        .as_deref()
        .map(|k| format!(" key={k}"))
        .unwrap_or_default();
    eprintln!(
        "node-get: found={found}{hops}{key} state_bytes={}",
        response
            .state_hex
            .as_ref()
            .map(|h| h.len() / 2)
            .unwrap_or(0)
    );
    if let Some(hex_state) = response.state_hex {
        let state = hex::decode(hex_state)?;
        if let Ok(text) = std::str::from_utf8(&state) {
            print!("{text}");
        } else {
            println!("{}", hex::encode(state));
        }
    }
    if !found {
        return Err("contract not found".into());
    }
    Ok(())
}

pub fn run_debug_client(op: &str, args: Vec<String>) -> Result<(), BoxError> {
    let mut socket: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut limit = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: test-freenet node {op} [--socket PATH | --data-dir DIR]{}",
                    if op == "events" { " [--limit N]" } else { "" }
                );
                println!("  --data-dir DIR  Use DIR/node.sock");
                println!("  --socket PATH   Explicit socket override");
                println!(
                    "  Without either, discovers .freenet-node/node.sock or the only */node.sock"
                );
                if op == "events" {
                    println!("  --limit N       Max recent events to return (default: 50)");
                }
                return Ok(());
            }
            "--socket" => {
                socket = Some(args.next().ok_or("--socket requires a path")?.into());
            }
            "--data-dir" => {
                data_dir = Some(args.next().ok_or("--data-dir requires a path")?.into());
            }
            "--limit" if op == "events" => {
                let value = args.next().ok_or("--limit requires a number")?;
                limit = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --limit: {value}"))?,
                );
            }
            other => return Err(format!("unknown node {op} option: {other}").into()),
        }
    }
    let socket = resolve_socket(socket, data_dir.as_deref())?;
    let request = ApiRequest {
        op: op.to_owned(),
        contract: String::new(),
        limit,
    };
    let response = request_node(&socket, &request, Duration::from_secs(5))?;
    let data = response.data.unwrap_or(Value::Null);
    println!("{}", serde_json::to_string_pretty(&data)?);
    Ok(())
}
