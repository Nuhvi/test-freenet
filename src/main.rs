mod dial;
mod term;
mod transport;
mod wire;

use std::net::UdpSocket;
use std::time::Duration;
use transport::{
    build_intro, check_compatible, getrandom, recv_decrypted, send_symmetric, symmetric_key,
    version_summary,
};
use wire::{
    ConnectMsg, ConnectRequest, GetMsg, GetMsgResult, GetStreamingPayload, Location, NetMessage,
    NetMessageV1, OutboundConnection, OutboundConnectionV2, PeerAddr, PeerKeyLocation,
    SymmetricMessage, SymmetricMessagePayload, Transaction, TransactionType, TransportPublicKey,
    VisitedPeers,
};
use x25519_dalek::{PublicKey, StaticSecret};

static VERBOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static RAW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static MAX_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1024);

fn verbose() -> bool {
    VERBOSE.load(std::sync::atomic::Ordering::Relaxed)
}
fn raw() -> bool {
    RAW.load(std::sync::atomic::Ordering::Relaxed)
}
fn max_bytes() -> usize {
    MAX_BYTES.load(std::sync::atomic::Ordering::Relaxed)
}

static GATEWAY_LABEL: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn set_gateway_label(label: &str) {
    *GATEWAY_LABEL.lock().unwrap() = label.to_owned();
}

macro_rules! vlog {
    ($($t:tt)*) => {
        if crate::verbose() {
            let label = crate::GATEWAY_LABEL.lock().unwrap();
            eprintln!("{}", crate::term::labeled(&label, format_args!($($t)*)));
        }
    };
}

macro_rules! clog {
    ($($t:tt)*) => {{
        let label = crate::GATEWAY_LABEL.lock().unwrap();
        eprintln!("{}", crate::term::labeled(&label, format_args!($($t)*)));
    }};
}

#[derive(Clone)]
struct Gateway {
    label: String,
    host: String,
    pubkey_hex: String,
}

fn default_gateways() -> Vec<Gateway> {
    // Mirrors freenet-core FALLBACK_GATEWAYS in config.rs (and
    // https://freenet.org/keys/gateways.toml).
    vec![
        Gateway {
            label: "gw1".into(),
            host: "gw1.freenet.org:31337".into(),
            pubkey_hex: "25836988b1d2449f7971a3c553dc896619a170d9c6ad46e75c2443778d70585a".into(),
        },
        Gateway {
            label: "gw2".into(),
            host: "gw2.freenet.org:31338".into(),
            pubkey_hex: "a7e93b2b0f6c353a66a115b618547bcb739353f4640f1431cae91833beaf690c".into(),
        },
        Gateway {
            label: "gw3".into(),
            host: "gw3.freenet.org:31336".into(),
            pubkey_hex: "0d4a65d85b0772d46878668ecbad74332aa599dbea947969eb6c99def5adbb62".into(),
        },
    ]
}

fn parse_gateway_arg(s: &str) -> Result<Gateway, Box<dyn std::error::Error>> {
    let (host, pubkey) = s
        .split_once(',')
        .ok_or_else(|| format!("--gateway expects HOST:PORT,PUBKEYHEX, got {s:?}"))?;
    let pubkey = pubkey.trim();
    let bytes = hex::decode(pubkey).map_err(|e| format!("invalid gateway pubkey hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "gateway pubkey must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )
        .into());
    }
    let host = host.trim();
    if host.is_empty() {
        return Err("empty gateway address".into());
    }
    Ok(Gateway {
        label: host.to_owned(),
        host: host.to_owned(),
        pubkey_hex: pubkey.to_lowercase(),
    })
}

#[derive(Default)]
struct QueryResult {
    found: bool,
    not_found: bool,
    aborted: bool,
    state: Option<Vec<u8>>,
    hops: Option<usize>,
    key: Option<String>,
    endpoint: Option<String>,
    connect_status: Option<&'static str>,
    acceptors: Vec<PeerKeyLocation>,
    dial: Option<Result<dial::DialInfo, String>>,
}

const CONNECT_COLLECT_WINDOW: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Get,
    Connect,
}

enum RequestMode {
    Get { instance_id: [u8; 32] },
    Connect { desired_location: f64 },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut verbose = false;
    let mut raw = false;
    let mut command: Option<Command> = None;
    let mut dial_acceptor = false;
    let mut max_bytes: usize = 1024;
    let mut contract: Option<String> = None;
    let mut gateways: Vec<Gateway> = Vec::new();
    let mut htl: usize = 10;
    let mut timeout_secs: u64 = 15;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-v" | "--verbose" => verbose = true,
            "--raw" => raw = true,
            "--dial" => dial_acceptor = true,
            "--max-bytes" => {
                let v = args.next().ok_or("--max-bytes requires a value")?;
                max_bytes = v.parse().map_err(|_| format!("invalid --max-bytes: {v}"))?;
            }
            "--gateway" => {
                let v = args
                    .next()
                    .ok_or("--gateway requires HOST:PORT,PUBKEYHEX")?;
                gateways.push(parse_gateway_arg(&v)?);
            }
            "--htl" => {
                let v = args.next().ok_or("--htl requires a value")?;
                htl = v.parse().map_err(|_| format!("invalid --htl: {v}"))?;
            }
            "--timeout" => {
                let v = args.next().ok_or("--timeout requires seconds")?;
                timeout_secs = v.parse().map_err(|_| format!("invalid --timeout: {v}"))?;
                if timeout_secs == 0 {
                    return Err("--timeout must be >= 1".into());
                }
            }
            "-h" | "--help" => {
                println!("Usage:");
                println!(
                    "  test-freenet [options] [<contract-id-base58>]                     # default: GET"
                );
                println!(
                    "  test-freenet get [options] [<contract-id-base58>]                 # GET contract state"
                );
                println!(
                    "  test-freenet connect [options] [<contract-id-base58|location>]    # CONNECT probe"
                );
                println!();
                println!(
                    "Fetches a contract's state from Freenet gateways over UDP (no websocket),\n\
                     or sends a CONNECT join request and prints the returned messages.\n\
                     By default queries all known public gateways and compares GET state."
                );
                println!();
                println!("Options:");
                println!("  -v, --verbose      Show handshake/request/response details on stderr");
                println!("      --raw          Write full raw state bytes to stdout");
                println!(
                    "      --max-bytes N  Max bytes to output (default: 1024, ignored with --raw)"
                );
                println!(
                    "      --gateway H:P,K  Query this gateway (HOST:PORT,PUBKEYHEX); repeatable"
                );
                println!("      --htl N        Hops-to-live (default: 10; TTL for connect)");
                println!("      --timeout SECS Per-gateway wait deadline (default: 15)");
                println!("      --dial         After CONNECT Response, dial the acceptor directly");
                println!();
                println!(
                    "For connect, the positional argument can be a contract id (location derived\n\
                     from it), an explicit location in [0, 1], or omitted for a random location."
                );
                return Ok(());
            }
            s if s.starts_with('-') => return Err(format!("unknown option: {s}").into()),
            s => {
                if command.is_none() && contract.is_none() && (s == "get" || s == "connect") {
                    command = Some(if s == "get" {
                        Command::Get
                    } else {
                        Command::Connect
                    });
                } else if contract.is_some() {
                    return Err("only one contract id / location argument expected".into());
                } else {
                    contract = Some(s.to_string());
                }
            }
        }
    }
    VERBOSE.store(verbose, std::sync::atomic::Ordering::Relaxed);
    RAW.store(raw, std::sync::atomic::Ordering::Relaxed);
    MAX_BYTES.store(max_bytes, std::sync::atomic::Ordering::Relaxed);

    if gateways.is_empty() {
        gateways = default_gateways();
    }

    let connect_mode = matches!(command.unwrap_or(Command::Get), Command::Connect);
    if dial_acceptor && !connect_mode {
        return Err("--dial requires the connect command".into());
    }
    let mode = if connect_mode {
        let desired_location = match &contract {
            Some(s) => match bs58_decode(s) {
                Ok(bytes) if bytes.len() == 32 => location_from_bytes(&bytes),
                _ => match s.parse::<f64>() {
                    Ok(v) if v.is_finite() && (0.0..=1.0).contains(&v) => {
                        if v == 0.0 { 0.0 } else { v }
                    }
                    _ => {
                        return Err(format!(
                            "connect expects a 32-byte base58 contract id or a location in [0, 1], got {s:?}"
                        )
                        .into())
                    }
                },
            },
            None => {
                let mut b = [0u8; 32];
                getrandom(&mut b);
                location_from_bytes(&b)
            }
        };
        RequestMode::Connect { desired_location }
    } else {
        let instance_id: [u8; 32] = if let Some(ref s) = contract {
            let bytes = bs58_decode(s)?;
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("contract id must decode to 32 bytes, got {}", bytes.len()))?
        } else {
            let mut b = [0u8; 32];
            getrandom(&mut b);
            b
        };
        RequestMode::Get { instance_id }
    };

    let multi = gateways.len() > 1;
    let mut outcomes: Vec<(Gateway, Result<QueryResult, String>)> = Vec::new();
    for gw in &gateways {
        set_gateway_label(&gw.label);
        if connect_mode {
            if let RequestMode::Connect { desired_location } = &mode {
                vlog!("* CONNECT desired_location={desired_location}");
            }
            if let Some(ref s) = contract {
                vlog!("* target argument: {s}");
            } else {
                vlog!("* CONNECT with random target location");
            }
        } else if let Some(ref s) = contract {
            vlog!("* querying contract: {s}");
        } else {
            vlog!("* querying random contract (pass a base58 contract id arg to query a real one)");
        }
        let res =
            query_gateway(gw, &mode, htl, timeout_secs, dial_acceptor).map_err(|e| e.to_string());
        outcomes.push((gw.clone(), res));
    }

    if connect_mode {
        if !multi {
            set_gateway_label(&gateways[0].label);
            return match &outcomes[0].1 {
                Ok(r) => {
                    if r.connect_status.is_none() {
                        eprintln!("{}", term::error("no CONNECT response"));
                        std::process::exit(1);
                    }
                    if dial_acceptor {
                        match &r.dial {
                            Some(Ok(_)) => {}
                            Some(Err(e)) => {
                                eprintln!("{}", term::error(format!("direct dial failed: {e}")));
                                std::process::exit(1);
                            }
                            None => {
                                eprintln!("{}", term::error("no acceptor to dial"));
                                std::process::exit(1);
                            }
                        }
                    }
                    Ok(())
                }
                Err(e) => {
                    eprintln!("{}", term::error(e));
                    if e.contains("timed out") {
                        std::process::exit(2);
                    }
                    std::process::exit(1);
                }
            };
        }
        set_gateway_label("");
        for (gw, res) in &outcomes {
            match res {
                Ok(r) => {
                    let dial_text = if dial_acceptor {
                        match &r.dial {
                            Some(Ok(info)) => format!(
                                " dial={} via={} peer={} pong={}",
                                term::status("connected"),
                                info.via,
                                info.remote_addr,
                                info.pong
                            ),
                            Some(Err(e)) => {
                                format!(" dial={}:{e}", term::status("failed"))
                            }
                            None => format!(" dial={}", term::status("not-attempted")),
                        }
                    } else {
                        String::new()
                    };
                    let status = r.connect_status.unwrap_or("no-response");
                    eprintln!(
                        "{}",
                        term::labeled(
                            &gw.label,
                            format_args!(
                                "endpoint={} status=connect-{}{}",
                                r.endpoint.as_deref().unwrap_or(&gw.host),
                                term::status(status),
                                dial_text
                            )
                        )
                    );
                }
                Err(e) => eprintln!(
                    "{}",
                    term::labeled(
                        &gw.label,
                        format_args!("endpoint={} {}", gw.host, term::error(e))
                    )
                ),
            }
        }
        let any_ok = outcomes.iter().any(|(_, res)| match res {
            Ok(r) => {
                if dial_acceptor {
                    matches!(r.dial, Some(Ok(_)))
                } else {
                    r.connect_status.is_some()
                }
            }
            _ => false,
        });
        return if any_ok {
            Ok(())
        } else {
            std::process::exit(1);
        };
    }

    if !multi {
        set_gateway_label(&gateways[0].label);
        return match &outcomes[0].1 {
            Ok(r) if r.aborted => {
                eprintln!(
                    "{}",
                    term::error(format!(
                        "request aborted by network tx={}",
                        r.key.as_deref().unwrap_or("?")
                    ))
                );
                std::process::exit(1);
            }
            Ok(r) if r.not_found => {
                let shown = contract.clone().unwrap_or_else(|| match &mode {
                    RequestMode::Get { instance_id } => hex::encode(instance_id),
                    RequestMode::Connect { desired_location } => desired_location.to_string(),
                });
                eprintln!("{}", term::not_found(shown));
                std::process::exit(1);
            }
            Ok(r) => {
                if let Some(state) = &r.state {
                    emit_state(state);
                }
                Ok(())
            }
            Err(e) => {
                eprintln!("{}", term::error(e));
                if e.contains("timed out") {
                    std::process::exit(2);
                }
                std::process::exit(1);
            }
        };
    }

    set_gateway_label("");
    for (gw, res) in &outcomes {
        match res {
            Ok(r) => {
                let status = if r.aborted {
                    "aborted"
                } else if r.not_found {
                    "not-found"
                } else if r.found {
                    "found"
                } else {
                    "no-response"
                };
                let bytes = r.state.as_ref().map(|s| s.len()).unwrap_or(0);
                let digest = r
                    .state
                    .as_ref()
                    .map(|s| hex::encode(&blake3::hash(s).as_bytes()[..8]))
                    .unwrap_or_else(|| "-".into());
                let hops = r.hops.map(|h| h.to_string()).unwrap_or_else(|| "?".into());
                eprintln!(
                    "{}",
                    term::labeled(
                        &gw.label,
                        format_args!(
                            "endpoint={} status={} hops={} bytes={} digest={}",
                            r.endpoint.as_deref().unwrap_or(&gw.host),
                            term::status(status),
                            hops,
                            bytes,
                            digest
                        )
                    )
                );
            }
            Err(e) => eprintln!(
                "{}",
                term::labeled(
                    &gw.label,
                    format_args!("endpoint={} {}", gw.host, term::error(e))
                )
            ),
        }
    }

    let mut all_agree = true;
    let mut first_state: Option<&[u8]> = None;
    let mut mismatch = false;
    for (_, res) in &outcomes {
        match res {
            Ok(r) if r.found && r.state.is_some() => {
                let state = r.state.as_deref().unwrap();
                match first_state {
                    None => first_state = Some(state),
                    Some(prev) if prev != state => mismatch = true,
                    _ => {}
                }
            }
            _ => all_agree = false,
        }
    }
    if mismatch {
        eprintln!("{}", term::error("gateways returned different state"));
        all_agree = false;
    }
    if let Some(state) = first_state {
        emit_state(state);
    }
    if all_agree {
        Ok(())
    } else {
        std::process::exit(1);
    }
}

fn query_gateway(
    gw: &Gateway,
    mode: &RequestMode,
    htl: usize,
    timeout_secs: u64,
    dial_acceptor: bool,
) -> Result<QueryResult, Box<dyn std::error::Error>> {
    use std::net::ToSocketAddrs;
    let gateway = gw
        .host
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("could not resolve gateway {}", gw.host))?;
    let gateway_pub_bytes = hex::decode(&gw.pubkey_hex)?;
    let gateway_pub = PublicKey::from(<[u8; 32]>::try_from(gateway_pub_bytes.as_slice())?);

    // The symmetric key the gateway will use to SEND to us (we decrypt with this).
    let mut inbound_sym_key_bytes = [0u8; 16];
    getrandom(&mut inbound_sym_key_bytes);

    let intro_packet = build_intro(&gateway_pub, &inbound_sym_key_bytes)?;

    vlog!("* connect gateway={gateway} host={}", gw.host);
    vlog!("* gateway_pubkey={}", gw.pubkey_hex);
    vlog!("* local_inbound_key={}", hex::encode(inbound_sym_key_bytes));

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    let local = sock.local_addr()?;
    vlog!("* local_udp={local}");

    for i in 0..3 {
        let n = sock.send_to(&intro_packet, gateway)?;
        vlog!("> intro attempt={i} bytes={n}");
        std::thread::sleep(Duration::from_millis(150));
    }

    // --- receive ack ---
    let (ack_plain, from) = recv_decrypted(&sock, &inbound_sym_key_bytes)?;
    vlog!("< handshake_ack from={from} bytes={}", ack_plain.len());
    let ack_msg: SymmetricMessage = bincode::deserialize(&ack_plain)?;

    let (outbound_key_bytes, remote_addr, remote_version) = match ack_msg.payload {
        SymmetricMessagePayload::AckConnectionV2 {
            connection:
                OutboundConnectionV2 {
                    key,
                    remote_addr,
                    protoc_version,
                },
        } => (key, remote_addr, Some(protoc_version)),
        SymmetricMessagePayload::AckConnection {
            result: Ok(OutboundConnection { key, remote_addr }),
        } => (key, remote_addr, None),
        SymmetricMessagePayload::AckConnection { result: Err(e) } => {
            return Err(format!("gateway rejected connection: {e}").into());
        }
        other => return Err(format!("unexpected ack payload: {other:?}").into()),
    };

    vlog!("<   packet_id={}", ack_msg.packet_id);
    vlog!(
        "<   gateway_outbound_key={}",
        hex::encode(outbound_key_bytes)
    );
    vlog!("<   observed_external_addr={remote_addr}");
    if let Some(v) = remote_version {
        let info = check_compatible(&v)
            .map_err(|e| format!("gateway protocol version incompatible: {e}"))?;
        vlog!(
            "<   gateway_protoc_version={} wire={}",
            info,
            hex::encode(v)
        );
    }

    let outbound_key = symmetric_key(&outbound_key_bytes)?;
    symmetric_key(&inbound_sym_key_bytes)?;

    // --- complete handshake: send our AckConnection back (packet_id 0) ---
    let our_ack = SymmetricMessage {
        packet_id: 0,
        confirm_receipt: vec![ack_msg.packet_id],
        payload: SymmetricMessagePayload::AckConnection {
            result: Ok(OutboundConnection {
                key: inbound_sym_key_bytes,
                remote_addr: local, // gateway will replace with observed addr anyway
            }),
        },
    };
    let ack_bytes = bincode::serialize(&our_ack)?;
    send_symmetric(&sock, gateway, &outbound_key, &ack_bytes)?;
    vlog!("> handshake_ack sent bytes={}", ack_bytes.len());

    // --- send a GET or CONNECT request ---
    let mut joiner_secret: Option<StaticSecret> = None;
    let mut joiner_pubkey_hex: Option<String> = None;
    let (tx, request_msg) = match mode {
        RequestMode::Get { instance_id } => {
            let tx = Transaction::new_random(TransactionType::Get);
            let req = NetMessage::V1(NetMessageV1::Get(GetMsg::Request {
                id: tx,
                instance_id: freenet_stdlib::prelude::ContractInstanceId::new(*instance_id),
                fetch_contract: false,
                htl,
                visited: VisitedPeers::empty(),
                subscribe: false,
            }));
            (tx, req)
        }
        RequestMode::Connect { desired_location } => {
            let tx = Transaction::new_random(TransactionType::Connect);
            let mut secret_bytes = [0u8; 32];
            getrandom(&mut secret_bytes);
            let secret = StaticSecret::from(secret_bytes);
            let public = PublicKey::from(&secret);
            joiner_secret = Some(secret);
            joiner_pubkey_hex = Some(hex::encode(public.as_bytes()));
            let request = ConnectRequest {
                desired_location: Location(*desired_location),
                joiner: PeerKeyLocation {
                    pub_key: TransportPublicKey(public.as_bytes().to_vec()),
                    peer_addr: PeerAddr::Unknown,
                },
                ttl: htl.min(u8::MAX as usize) as u8,
                visited: VisitedPeers::empty(),
                uphill_budget: 8,
            };
            let req = NetMessage::V1(NetMessageV1::Connect(ConnectMsg::Request {
                id: tx,
                payload: request,
            }));
            (tx, req)
        }
    };
    let req_bytes = bincode::serialize(&request_msg)?;
    let req_msg = SymmetricMessage {
        packet_id: 1,
        confirm_receipt: vec![ack_msg.packet_id],
        payload: SymmetricMessagePayload::ShortMessage { payload: req_bytes },
    };
    let req_packet = bincode::serialize(&req_msg)?;
    send_symmetric(&sock, gateway, &outbound_key, &req_packet)?;
    match mode {
        RequestMode::Get { instance_id } => {
            clog!(
                "> {} tx={} instance={} htl={htl}",
                term::bold("GET"),
                tx.id,
                hex::encode(instance_id)
            );
            vlog!(
                ">   fetch_contract=false subscribe=false packet_bytes={}",
                req_packet.len()
            );
        }
        RequestMode::Connect { desired_location } => {
            let ttl = htl.min(u8::MAX as usize) as u8;
            clog!(
                "> {} tx={} desired_location={desired_location} ttl={ttl} uphill_budget=8",
                term::bold("CONNECT"),
                tx.id
            );
            vlog!(
                ">   joiner_pubkey={} joiner_addr=unknown packet_bytes={}",
                joiner_pubkey_hex.as_deref().unwrap_or("?"),
                req_packet.len()
            );
        }
    }

    // --- listen for responses ---
    vlog!("* waiting for response ({timeout_secs}s)");
    let response_read_timeout = if dial_acceptor {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(5)
    };
    sock.set_read_timeout(Some(response_read_timeout))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut received_ids: Vec<u32> = Vec::new();
    let mut streams: std::collections::BTreeMap<u32, StreamState> =
        std::collections::BTreeMap::new();
    let mut stream_txs: std::collections::BTreeMap<u32, Transaction> =
        std::collections::BTreeMap::new();
    let mut outgoing_acks: Vec<(Transaction, wire::StreamId)> = Vec::new();
    let mut got_terminal = false;
    let mut collection_deadline: Option<std::time::Instant> = None;
    let mut result = QueryResult::default();
    result.endpoint = Some(gateway.to_string());
    while std::time::Instant::now() < deadline {
        if let Some(collect_until) = collection_deadline {
            if std::time::Instant::now() >= collect_until {
                got_terminal = true;
                break;
            }
        }
        let (plain, from_addr) = match recv_decrypted(&sock, &inbound_sym_key_bytes) {
            Ok(v) => v,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("timed out")
                    || msg.contains("WouldBlock")
                    || msg.contains("os error 35")
                    || msg.contains("10060")
                {
                    if got_terminal {
                        break;
                    }
                    continue;
                }
                vlog!("* recv error: {e}");
                continue;
            }
        };
        let msg: SymmetricMessage = match bincode::deserialize(&plain) {
            Ok(m) => m,
            Err(e) => {
                vlog!("* recv decode error: {e}");
                continue;
            }
        };
        received_ids.push(msg.packet_id);
        let terminal = handle_payload(
            &msg.payload,
            &mut streams,
            &mut stream_txs,
            &mut outgoing_acks,
            &tx,
            from_addr,
            &mut result,
        );

        for (id, stream_id) in outgoing_acks.drain(..) {
            let ack_msg = NetMessage::V1(NetMessageV1::Get(GetMsg::ResponseStreamingAck {
                id,
                stream_id,
            }));
            let ack_bytes = bincode::serialize(&ack_msg)?;
            let sym = SymmetricMessage {
                packet_id: 1000 + received_ids.len() as u32,
                confirm_receipt: received_ids.iter().copied().rev().take(20).collect(),
                payload: SymmetricMessagePayload::ShortMessage { payload: ack_bytes },
            };
            let _ = send_symmetric(&sock, gateway, &outbound_key, &bincode::serialize(&sym)?);
            vlog!("> response_streaming_ack stream={}", stream_id.0);
        }

        // Ack anything we receive so the gateway doesn't retransmit forever.
        let ack = SymmetricMessage {
            packet_id: 2 + received_ids.len() as u32,
            confirm_receipt: received_ids.iter().copied().rev().take(20).collect(),
            payload: SymmetricMessagePayload::NoOp,
        };
        let ack_bytes = bincode::serialize(&ack)?;
        let _ = send_symmetric(&sock, gateway, &outbound_key, &ack_bytes);

        if terminal {
            if dial_acceptor && !result.acceptors.is_empty() {
                if collection_deadline.is_none() {
                    let collect_until =
                        (std::time::Instant::now() + CONNECT_COLLECT_WINDOW).min(deadline);
                    collection_deadline = Some(collect_until);
                    vlog!(
                        "* collecting additional CONNECT responses for {}ms",
                        CONNECT_COLLECT_WINDOW.as_millis()
                    );
                }
            } else {
                got_terminal = true;
                break;
            }
        }
    }

    if !got_terminal && result.acceptors.is_empty() {
        return Err("timed out waiting for response".into());
    }

    if dial_acceptor {
        if !matches!(mode, RequestMode::Connect { .. }) {
            return Err("--dial requires the connect command".into());
        }
        if let Some(secret) = joiner_secret.as_ref() {
            if !result.acceptors.is_empty() {
                let dial_timeout = Duration::from_secs(timeout_secs.clamp(1, 3));
                for acceptor in &result.acceptors {
                    clog!("> dial acceptor=({})", fmt_peer(acceptor));
                }
                let outcome = dial::dial_acceptors(
                    &sock,
                    &result.acceptors,
                    secret,
                    dial_timeout,
                    verbose(),
                    &gw.label,
                );
                match &outcome {
                    Ok(info) => {
                        let version_text = info
                            .remote_version
                            .map(|v| version_summary(&v))
                            .unwrap_or_else(|| "?".into());
                        clog!(
                            "< dial {} via={} peer={} peer_pubkey={} pong={} version={version_text}",
                            term::green("connected"),
                            info.via,
                            info.remote_addr,
                            hex::encode(info.remote_pubkey),
                            info.pong
                        );
                        vlog!("< dial stats {}", info.diagnostics);
                        if let Some(observed) = info.observed_self_addr {
                            vlog!("< dial observed_self={observed}");
                        }
                    }
                    Err(e) => clog!("< dial {}: {e}", term::red("failed")),
                }
                result.dial = Some(outcome);
            }
        }
    }
    Ok(result)
}

#[derive(Default)]
struct StreamState {
    total: u64,
    frags: std::collections::BTreeMap<u32, Vec<u8>>,
    assembled: bool,
    last_reported: u64,
}

const WIRE_ZSTD_PREFIX: [u8; 4] = [1, 0, 0, 0];
const WIRE_ZSTD_MAX_BYTES: usize = 16 * 1024 * 1024;

fn maybe_decompress(wire: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>, Box<dyn std::error::Error>> {
    use std::io::Read;
    if !wire.starts_with(&WIRE_ZSTD_PREFIX) {
        return Ok(std::borrow::Cow::Borrowed(wire));
    }
    let mut dec = zstd::stream::read::Decoder::new(&wire[4..])?;
    let mut out = Vec::new();
    let mut limited = dec.by_ref().take((WIRE_ZSTD_MAX_BYTES + 1) as u64);
    limited.read_to_end(&mut out)?;
    if out.len() > WIRE_ZSTD_MAX_BYTES {
        return Err("decompressed payload exceeds limit".into());
    }
    if out.starts_with(&WIRE_ZSTD_PREFIX) {
        return Err("nested compressed frame".into());
    }
    Ok(std::borrow::Cow::Owned(out))
}

fn hex_preview(bytes: &[u8], n: usize) -> String {
    bytes
        .iter()
        .take(n)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn handle_payload(
    payload: &SymmetricMessagePayload,
    streams: &mut std::collections::BTreeMap<u32, StreamState>,
    stream_txs: &mut std::collections::BTreeMap<u32, Transaction>,
    outgoing_acks: &mut Vec<(Transaction, wire::StreamId)>,
    our_tx: &Transaction,
    from_addr: std::net::SocketAddr,
    query: &mut QueryResult,
) -> bool {
    match payload {
        SymmetricMessagePayload::ShortMessage { payload } => {
            let decompressed = match maybe_decompress(payload) {
                Ok(v) => v,
                Err(e) => {
                    vlog!(
                        "< unknown compressed short message: {e} ({} bytes)",
                        payload.len()
                    );
                    vlog!("<   payload prefix: {}", hex_preview(payload, 32));
                    return false;
                }
            };
            let payload: &[u8] = &decompressed;
            if payload.len() >= 8 {
                let outer = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                let inner = u32::from_le_bytes(payload[4..8].try_into().unwrap());
                if outer == 0 && inner == 0 {
                    match bincode::deserialize::<NetMessage>(payload) {
                        Ok(NetMessage::V1(NetMessageV1::Connect(connect))) => {
                            return handle_connect(connect, from_addr, query);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            vlog!(
                                "< unrecognized Connect message: {e} ({} bytes)",
                                payload.len()
                            );
                            vlog!("<   payload prefix: {}", hex_preview(payload, 32));
                            return false;
                        }
                    }
                }
                if outer == 0 && inner == 2 {
                    match bincode::deserialize::<NetMessage>(payload) {
                        Ok(NetMessage::V1(NetMessageV1::Get(get))) => {
                            return handle_get(get, stream_txs, outgoing_acks, from_addr, query);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            vlog!("< unrecognized Get response: {e} ({} bytes)", payload.len());
                            vlog!("<   payload prefix: {}", hex_preview(payload, 32));
                            return false;
                        }
                    }
                }
                if outer == 0 && inner == 5 {
                    if let Ok(NetMessage::V1(NetMessageV1::Aborted(tx))) =
                        bincode::deserialize::<NetMessage>(payload)
                    {
                        if tx.id == our_tx.id {
                            vlog!("< request aborted by network tx={}", tx.id);
                            query.aborted = true;
                            query.key = Some(tx.id.to_string());
                            return true;
                        }
                        vlog!("< message Aborted tx={}", tx.id);
                        return false;
                    }
                }
                let name = match (outer, inner) {
                    (0, 0) => "Connect",
                    (0, 1) => "Put",
                    (0, 2) => "Get",
                    (0, 3) => "Subscribe",
                    (0, 4) => "Update",
                    (0, 5) => "Aborted",
                    (0, 6) => "NeighborHosting",
                    (0, 7) => "InterestSync",
                    (0, 8) => "ReadyState",
                    (0, 9) => "SubscribeHint",
                    _ => "Unknown",
                };
                vlog!(
                    "< message {name} from={from_addr} ({} bytes)",
                    payload.len()
                );
                if name == "Unknown" {
                    vlog!("<   payload prefix: {}", hex_preview(payload, 32));
                }
                return false;
            }
            vlog!("< message short ({} bytes)", payload.len());
            false
        }
        SymmetricMessagePayload::Ping { .. }
        | SymmetricMessagePayload::Pong { .. }
        | SymmetricMessagePayload::NoOp
        | SymmetricMessagePayload::AckConnection { .. }
        | SymmetricMessagePayload::AckConnectionV2 { .. }
        | SymmetricMessagePayload::Upgrade(_) => false, // noise for this probe
        SymmetricMessagePayload::StreamFragment {
            stream_id,
            total_length_bytes,
            fragment_number,
            payload,
            ..
        } => {
            let st = streams.entry(stream_id.0).or_default();
            st.total = *total_length_bytes;
            st.frags.insert(*fragment_number, payload.clone());
            let have: u64 = st.frags.values().map(|v| v.len() as u64).sum();
            let total = *total_length_bytes;
            if st.last_reported == 0 {
                vlog!(
                    "< streaming stream={} from={from_addr} total_bytes={total}",
                    stream_id.0
                );
            }
            // report progress occasionally
            if have == total
                || have.saturating_sub(st.last_reported) >= 128 * 1024
                || st.last_reported == 0
            {
                let pct = (have as f64 / total.max(1) as f64) * 100.0;
                vlog!("<   stream {have}/{total} ({pct:.0}%)");
                st.last_reported = have;
            }
            if !st.assembled && have >= total {
                st.assembled = true;
                let mut buf = Vec::with_capacity(total as usize);
                for frag in st.frags.values() {
                    buf.extend_from_slice(frag);
                }
                buf.truncate(total as usize);
                if let Some(sid) = stream_txs.get(&stream_id.0) {
                    outgoing_acks.push((*sid, *stream_id));
                }
                // Stream bytes may themselves be a wire-compressed frame
                // (`[1,0,0,0] || zstd`) wrapping a NetMessage or stream payload.
                let maybe_plain = maybe_decompress(&buf);
                let candidate: &[u8] = match &maybe_plain {
                    Ok(v) => v,
                    Err(e) => {
                        vlog!("< streamed payload decompression failed: {e}");
                        &buf
                    }
                };
                // Some versions stream a full compressed NetMessage::Get response.
                // Decoding it recovers the fields the streaming header lacks
                // (notably hop_count and the contract key).
                if let Ok(NetMessage::V1(NetMessageV1::Get(get))) =
                    bincode::deserialize::<NetMessage>(candidate)
                {
                    return handle_get(get, stream_txs, outgoing_acks, from_addr, query);
                }
                // Best-effort decode of known streamed payload shapes; anything
                // unfamiliar is emitted as raw bytes (UTF-8 text or hexdump).
                if let Ok(p) = bincode::deserialize::<GetStreamingPayload>(candidate) {
                    let state_len = p.value.state.as_ref().map(|s| s.size()).unwrap_or(0);
                    let has_contract = p.value.contract.is_some();
                    vlog!("< response Get Found (streamed) key={}", p.key);
                    vlog!("< state_bytes={state_len} has_contract={has_contract}");
                    query.found = true;
                    query.key = Some(p.key.to_string());
                    query.state = p.value.state.as_ref().map(|s| s.as_ref().to_vec());
                    return true;
                }
                if let Ok(p) = bincode::deserialize::<wire::GetCodeHashStreamingPayload>(candidate)
                {
                    vlog!("< response Get CodeHash (streamed) key={}", p.key);
                    vlog!("< state_bytes={}", p.state.size());
                    query.found = true;
                    query.key = Some(p.key.to_string());
                    query.state = Some(p.state.as_ref().to_vec());
                    return true;
                }
                vlog!(
                    "< streamed response (unknown shape, {} bytes) key_prefix={}",
                    buf.len(),
                    hex_preview(&buf, 16)
                );
                query.found = true;
                query.state = Some(candidate.to_vec());
                return true;
            }
            false
        }
    }
}

fn fmt_peer(p: &PeerKeyLocation) -> String {
    let addr = match &p.peer_addr {
        PeerAddr::Unknown => "<unknown>".to_string(),
        PeerAddr::Known(a) => a.to_string(),
    };
    format!("pubkey={} addr={addr}", hex::encode(&p.pub_key.0))
}

fn handle_connect(
    msg: ConnectMsg,
    from_addr: std::net::SocketAddr,
    query: &mut QueryResult,
) -> bool {
    match msg {
        ConnectMsg::ObservedAddress { id, address } => {
            clog!(
                "< connect {} tx={} from={from_addr} address={address}",
                term::cyan("ObservedAddress"),
                id.id
            );
            false
        }
        ConnectMsg::Response { id, payload } => {
            let acceptor = fmt_peer(&payload.acceptor);
            clog!(
                "< connect {} tx={} from={from_addr} acceptor=({acceptor})",
                term::green("Response"),
                id.id
            );
            query.connect_status = Some("response");
            query.acceptors.push(payload.acceptor);
            true
        }
        ConnectMsg::Rejected {
            id,
            desired_location,
        } => {
            clog!(
                "< connect {} tx={} from={from_addr} desired_location={}",
                term::yellow("Rejected"),
                id.id,
                desired_location.0
            );
            if query.acceptors.is_empty() {
                query.connect_status = Some("rejected");
                true
            } else {
                false
            }
        }
        ConnectMsg::ConnectFailed {
            id,
            failed_acceptor_addr,
        } => {
            clog!(
                "< connect {} tx={} from={from_addr} failed_acceptor_addr={failed_acceptor_addr}",
                term::red("ConnectFailed"),
                id.id
            );
            if query.acceptors.is_empty() {
                query.connect_status = Some("connect-failed");
                true
            } else {
                false
            }
        }
        ConnectMsg::Request { id, payload } => {
            vlog!(
                "< connect Request tx={} from={from_addr} desired={}",
                id.id,
                payload.desired_location.0
            );
            false
        }
    }
}

fn handle_get(
    get: GetMsg,
    stream_txs: &mut std::collections::BTreeMap<u32, Transaction>,
    _outgoing_acks: &mut Vec<(Transaction, wire::StreamId)>,
    from_addr: std::net::SocketAddr,
    query: &mut QueryResult,
) -> bool {
    match get {
        GetMsg::Response {
            id,
            instance_id,
            result,
            hop_count,
        } => match result {
            GetMsgResult::Found { key, value } => {
                let state_len = value.state.as_ref().map(|s| s.size()).unwrap_or(0);
                let has_contract = value.contract.is_some();
                vlog!(
                    "< response Get Found tx={} hops={hop_count} from={from_addr} key={key}",
                    id.id
                );
                vlog!("< state_bytes={state_len} has_contract={has_contract}");
                query.found = true;
                query.hops = Some(hop_count);
                query.key = Some(key.to_string());
                query.state = value.state.as_ref().map(|s| s.as_ref().to_vec());
                true
            }
            GetMsgResult::NotFound => {
                vlog!(
                    "< response Get NotFound tx={} hops={hop_count} from={from_addr} instance={instance_id}",
                    id.id
                );
                query.not_found = true;
                query.hops = Some(hop_count);
                true
            }
        },
        GetMsg::ResponseCodeHash {
            id,
            instance_id,
            key,
            state,
            params: _,
            hop_count,
        } => {
            vlog!(
                "< response Get CodeHash tx={} hops={hop_count} from={from_addr} key={key}",
                id.id
            );
            vlog!("<   instance={instance_id} state_bytes={}", state.size());
            query.found = true;
            query.hops = Some(hop_count);
            query.key = Some(key.to_string());
            query.state = Some(state.as_ref().to_vec());
            true
        }
        GetMsg::ResponseStreaming {
            id,
            instance_id,
            stream_id,
            key,
            total_size,
            includes_contract,
        } => {
            vlog!(
                "< response Get ResponseStreaming tx={} from={from_addr}",
                id.id
            );
            vlog!("<   instance={instance_id}");
            vlog!("<   key={key}");
            vlog!(
                "<   stream_id={} total_bytes={total_size} includes_contract={includes_contract}",
                stream_id.0
            );
            stream_txs.insert(stream_id.0, id);
            false
        }
        GetMsg::ResponseCodeHashStreaming {
            id,
            instance_id,
            stream_id,
            key,
            total_size,
            hop_count,
        } => {
            vlog!(
                "< response Get CodeHashStreaming tx={} hops={hop_count} from={from_addr}",
                id.id
            );
            vlog!("<   instance={instance_id} key={key}");
            vlog!("<   stream_id={} total_bytes={total_size}", stream_id.0);
            stream_txs.insert(stream_id.0, id);
            false
        }
        GetMsg::ForwardingAck { id, instance_id } => {
            vlog!(
                "< forwarding_ack tx={} instance={instance_id} from={from_addr}",
                id.id
            );
            false
        }
        other => {
            vlog!("< response Get (other): {other:?}");
            false
        }
    }
}

fn emit_state(bytes: &[u8]) {
    if verbose() {
        let preview: String = bytes.iter().take(120).map(|b| format!("{b:02x}")).collect();
        let label = GATEWAY_LABEL.lock().unwrap();
        eprintln!(
            "{}",
            term::labeled(
                &label,
                format_args!(
                    "< state_preview: {preview}{}",
                    if bytes.len() > 120 { "..." } else { "" }
                )
            )
        );
    }

    use std::io::Write;
    let mut out = std::io::stdout().lock();

    if raw() {
        let _ = out.write_all(bytes);
        return;
    }

    let max = max_bytes();
    let truncated = bytes.len() > max;
    let slice = if truncated { &bytes[..max] } else { bytes };

    if std::str::from_utf8(bytes).is_ok() {
        // Text: print as-is (up to limit).
        let _ = out.write_all(slice);
        if truncated || !slice.ends_with(b"\n") {
            let _ = out.write_all(b"\n");
        }
        drop(out);
        if truncated {
            eprintln!(
                "{}",
                term::dim(format!(
                    "... ({} bytes total, truncated to {max}; use --raw or --max-bytes N)",
                    bytes.len()
                ))
            );
        }
    } else {
        // Binary: don't dump raw bytes to terminal by default; show a safe hexdump preview.
        let _ = writeln!(out, "[binary state: {} bytes]", bytes.len());
        let show = slice.len().min(256);
        for (i, chunk) in bytes[..show].chunks(16).enumerate() {
            let _ = write!(out, "{:08x}  ", i * 16);
            for (j, b) in chunk.iter().enumerate() {
                let _ = write!(out, "{b:02x} ");
                if j == 7 {
                    let _ = write!(out, " ");
                }
            }
            for j in chunk.len()..16 {
                let _ = write!(out, "   ");
                if j == 7 {
                    let _ = write!(out, " ");
                }
            }
            let _ = write!(out, " |");
            for b in chunk {
                let c = if *b >= 0x20 && *b <= 0x7e {
                    *b as char
                } else {
                    '.'
                };
                let _ = write!(out, "{c}");
            }
            let _ = writeln!(out, "|");
        }
        drop(out);
        if bytes.len() > show {
            eprintln!(
                "{}",
                term::dim(format!(
                    "... ({} bytes total; use --raw to dump full bytes, or --max-bytes N for a larger preview)",
                    bytes.len()
                ))
            );
        }
    }
}

fn location_from_bytes(bytes: &[u8]) -> f64 {
    // Same location derivation as freenet-core Location::from(instance_id).
    let mut location = 0.0;
    let mut divisor = 256.0;
    for byte in bytes {
        location += *byte as f64 / divisor;
        divisor *= 256.0;
    }
    if location == 0.0 { 0.0 } else { location }
}

fn bs58_decode(s: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut result: Vec<u8> = vec![0];
    for c in s.bytes() {
        let mut val = ALPHABET
            .iter()
            .position(|&x| x == c)
            .ok_or_else(|| format!("invalid base58 char: {}", c as char))?
            as u32;
        for byte in result.iter_mut() {
            val += (*byte as u32) * 58;
            *byte = (val & 0xff) as u8;
            val >>= 8;
        }
        while val > 0 {
            result.push((val & 0xff) as u8);
            val >>= 8;
        }
    }
    for c in s.bytes() {
        if c == b'1' {
            result.push(0);
        } else {
            break;
        }
    }
    result.reverse();
    Ok(result)
}
