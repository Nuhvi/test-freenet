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

const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_DIAL_INTERVAL: Duration = Duration::from_millis(200);
const DEFAULT_DIAL_ATTEMPTS: usize = 3;
const DEFAULT_ROUNDS: usize = 2;
const DEFAULT_ROUND_DELAY: Duration = Duration::from_millis(500);

#[derive(Clone, Copy)]
struct DialOptions {
    timeout: Duration,
    interval: Duration,
    attempts: usize,
    rounds: usize,
    round_delay: Duration,
}

#[derive(Clone, Copy)]
struct QueryOptions {
    htl: usize,
    timeout_secs: u64,
    dial: Option<DialOptions>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Get,
    Connect,
}

enum RequestMode {
    Get { instance_id: [u8; 32] },
    Connect { desired_location: Option<f64> },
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
    let mut dial_timeout = DEFAULT_DIAL_TIMEOUT;
    let mut dial_interval = DEFAULT_DIAL_INTERVAL;
    let mut dial_attempts = DEFAULT_DIAL_ATTEMPTS;
    let mut rounds = DEFAULT_ROUNDS;
    let mut round_delay = DEFAULT_ROUND_DELAY;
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
            "--dial-timeout" => {
                let v = args.next().ok_or("--dial-timeout requires seconds")?;
                let secs: f64 = v
                    .parse()
                    .map_err(|_| format!("invalid --dial-timeout: {v}"))?;
                if !secs.is_finite() || secs <= 0.0 {
                    return Err("--dial-timeout must be > 0".into());
                }
                dial_timeout = Duration::from_secs_f64(secs);
            }
            "--dial-interval-ms" => {
                let v = args
                    .next()
                    .ok_or("--dial-interval-ms requires milliseconds")?;
                let ms: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --dial-interval-ms: {v}"))?;
                if ms == 0 {
                    return Err("--dial-interval-ms must be >= 1".into());
                }
                dial_interval = Duration::from_millis(ms);
            }
            "--dial-attempts" => {
                let v = args.next().ok_or("--dial-attempts requires a number")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --dial-attempts: {v}"))?;
                if n == 0 {
                    return Err("--dial-attempts must be >= 1".into());
                }
                dial_attempts = n;
            }
            "--rounds" => {
                let v = args.next().ok_or("--rounds requires a number")?;
                let n: usize = v.parse().map_err(|_| format!("invalid --rounds: {v}"))?;
                if n == 0 {
                    return Err("--rounds must be >= 1".into());
                }
                rounds = n;
            }
            "--round-delay-ms" => {
                let v = args
                    .next()
                    .ok_or("--round-delay-ms requires milliseconds")?;
                let ms: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --round-delay-ms: {v}"))?;
                round_delay = Duration::from_millis(ms);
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
                    "  test-freenet connect [options] [<contract-id-base58|location|self>] # CONNECT probe"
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
                println!(
                    "      --dial-timeout SECS      Per-acceptor direct dial deadline (default: 3)"
                );
                println!(
                    "      --dial-interval-ms N     Intro retry interval during direct dial (default: 200)"
                );
                println!(
                    "      --dial-attempts N        Max acceptors to dial per gateway transaction (default: 3)"
                );
                println!(
                    "      --rounds N               CONNECT transactions per gateway when dialing fails (default: 2)"
                );
                println!(
                    "      --round-delay-ms N       Pause between failed CONNECT rounds (default: 500)"
                );
                println!();
                println!(
                    "For connect, the positional argument can be a contract id (location derived\n\
                     from it), an explicit location in [0, 1], 'self' (location from\n\
                     the gateway-observed source address), or omitted for a random location."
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
            Some(s) if s == "self" => None,
            Some(s) => match bs58_decode(s) {
                Ok(bytes) if bytes.len() == 32 => Some(location_from_bytes(&bytes)),
                _ => match s.parse::<f64>() {
                    Ok(v) if v.is_finite() && (0.0..=1.0).contains(&v) => {
                        Some(if v == 0.0 { 0.0 } else { v })
                    }
                    _ => {
                        return Err(format!(
                            "connect expects a 32-byte base58 contract id, a location in [0, 1], or 'self', got {s:?}"
                        )
                        .into())
                    }
                },
            },
            None => {
                let mut b = [0u8; 32];
                getrandom(&mut b);
                Some(location_from_bytes(&b))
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
    let query_options = QueryOptions {
        htl,
        timeout_secs,
        dial: dial_acceptor.then_some(DialOptions {
            timeout: dial_timeout,
            interval: dial_interval,
            attempts: dial_attempts,
            rounds,
            round_delay,
        }),
    };
    let mut outcomes: Vec<(Gateway, Result<QueryResult, String>)> = Vec::new();
    for gw in &gateways {
        set_gateway_label(&gw.label);
        if connect_mode {
            if let RequestMode::Connect { desired_location } = &mode {
                match desired_location {
                    Some(d) => vlog!("* CONNECT desired_location={d}"),
                    None => vlog!("* CONNECT desired_location=self (from observed address)"),
                }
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
        let res = query_gateway(gw, &mode, query_options).map_err(|e| e.to_string());
        let dial_succeeded = matches!(res.as_ref().ok().and_then(|r| r.dial.as_ref()), Some(Ok(_)));
        outcomes.push((gw.clone(), res));
        if connect_mode && dial_acceptor && dial_succeeded {
            break;
        }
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
                    RequestMode::Connect { desired_location } => desired_location
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "self".into()),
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
    opts: QueryOptions,
) -> Result<QueryResult, Box<dyn std::error::Error>> {
    use std::net::ToSocketAddrs;
    let htl = opts.htl;
    let timeout_secs = opts.timeout_secs;
    let dial_opts = opts.dial;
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

    // --- send a GET or CONNECT request, repeating failed CONNECT dials ---
    let resolved_connect_location = match mode {
        RequestMode::Connect { desired_location } => {
            Some(desired_location.unwrap_or_else(|| location_from_socket_addr(&remote_addr)))
        }
        RequestMode::Get { .. } => None,
    };
    let joiner_secret: Option<StaticSecret> = if matches!(mode, RequestMode::Connect { .. }) {
        let mut secret_bytes = [0u8; 32];
        getrandom(&mut secret_bytes);
        Some(StaticSecret::from(secret_bytes))
    } else {
        None
    };
    let mut exchange = GatewayExchange::new(&sock, gateway, &outbound_key, &inbound_sym_key_bytes)?;
    let round_count = dial_opts.map_or(1, |d| d.rounds.max(1));
    let round_delay = dial_opts.map_or(Duration::ZERO, |d| d.round_delay);
    let mut last_dial_failure: Option<QueryResult> = None;
    let mut last_round_error: Option<String> = None;

    for round in 0..round_count {
        if round > 0 && !round_delay.is_zero() {
            std::thread::sleep(round_delay);
        }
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
            RequestMode::Connect { .. } => {
                let tx = Transaction::new_random(TransactionType::Connect);
                let secret = joiner_secret
                    .as_ref()
                    .ok_or("missing joiner key for CONNECT")?;
                let public = PublicKey::from(secret);
                let desired_location =
                    resolved_connect_location.ok_or("missing resolved CONNECT location")?;
                let request = ConnectRequest {
                    desired_location: Location(desired_location),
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
        let receipts = if exchange.received_ids.is_empty() {
            vec![ack_msg.packet_id]
        } else {
            exchange.recent_receipts()
        };
        let req_len = exchange.send_payload_with_receipts(
            SymmetricMessagePayload::ShortMessage { payload: req_bytes },
            receipts,
        )?;
        match mode {
            RequestMode::Get { instance_id } => {
                clog!(
                    "> {} tx={} instance={} htl={htl}",
                    term::bold("GET"),
                    tx.id,
                    hex::encode(instance_id)
                );
                vlog!(">   fetch_contract=false subscribe=false packet_bytes={req_len}");
            }
            RequestMode::Connect { .. } => {
                let desired_location = resolved_connect_location.unwrap_or(0.0);
                let ttl = htl.min(u8::MAX as usize) as u8;
                if round > 0 {
                    vlog!("* CONNECT round {}/{}", round + 1, round_count);
                }
                clog!(
                    "> {} tx={} desired_location={desired_location} ttl={ttl} uphill_budget=8",
                    term::bold("CONNECT"),
                    tx.id
                );
                let public = PublicKey::from(joiner_secret.as_ref().unwrap());
                vlog!(
                    ">   joiner_pubkey={} joiner_addr=unknown packet_bytes={req_len}",
                    hex::encode(public.as_bytes())
                );
            }
        }

        if let Some(dial) = dial_opts {
            let secret = joiner_secret
                .as_ref()
                .ok_or("missing joiner key for direct dial")?;
            match run_connect_dial(gw, &sock, tx, secret, &mut exchange, timeout_secs, dial) {
                Ok(result) => {
                    if matches!(result.dial, Some(Ok(_))) {
                        return Ok(result);
                    }
                    last_dial_failure = Some(result);
                    if round + 1 < round_count {
                        vlog!(
                            "* CONNECT round {}/{} failed; retrying on same gateway",
                            round + 1,
                            round_count
                        );
                    }
                }
                Err(e) => {
                    last_round_error = Some(e.to_string());
                    if round + 1 < round_count {
                        vlog!(
                            "* CONNECT round {}/{} timed out; retrying on same gateway",
                            round + 1,
                            round_count
                        );
                    }
                }
            }
            continue;
        }

        // Non-dial response loop: GET or one-shot CONNECT probe.
        vlog!("* waiting for response ({timeout_secs}s)");
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
        let mut got_terminal = false;
        let mut result = QueryResult {
            endpoint: Some(gateway.to_string()),
            ..Default::default()
        };
        while std::time::Instant::now() < deadline {
            let (packet, from_addr) = match crate::transport::recv_raw(&sock) {
                Ok(v) => v,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    vlog!("* recv error: {e}");
                    continue;
                }
            };
            let terminal = match exchange.handle_packet(&packet, from_addr, &tx, &mut result) {
                Ok(t) => t,
                Err(e) => {
                    vlog!("* recv packet error: {e}");
                    continue;
                }
            };
            if terminal {
                got_terminal = true;
                break;
            }
        }

        if !got_terminal && result.acceptors.is_empty() {
            return Err("timed out waiting for response".into());
        }
        return Ok(result);
    }

    if let Some(result) = last_dial_failure {
        return Ok(result);
    }
    if let Some(err) = last_round_error {
        return Err(err.into());
    }
    Err("connect failed".into())
}

struct GatewayExchange<'a> {
    sock: &'a UdpSocket,
    gateway: std::net::SocketAddr,
    outbound_key: &'a aes_gcm::Aes128Gcm,
    inbound_cipher: aes_gcm::Aes128Gcm,
    received_ids: Vec<u32>,
    next_packet_id: u32,
    streams: std::collections::BTreeMap<u32, StreamState>,
    stream_txs: std::collections::BTreeMap<u32, Transaction>,
    outgoing_acks: Vec<(Transaction, wire::StreamId)>,
}

impl<'a> GatewayExchange<'a> {
    fn new(
        sock: &'a UdpSocket,
        gateway: std::net::SocketAddr,
        outbound_key: &'a aes_gcm::Aes128Gcm,
        inbound_key_bytes: &[u8; 16],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            sock,
            gateway,
            outbound_key,
            inbound_cipher: symmetric_key(inbound_key_bytes)?,
            received_ids: Vec::new(),
            next_packet_id: 1,
            streams: std::collections::BTreeMap::new(),
            stream_txs: std::collections::BTreeMap::new(),
            outgoing_acks: Vec::new(),
        })
    }

    fn recent_receipts(&self) -> Vec<u32> {
        self.received_ids.iter().copied().rev().take(20).collect()
    }

    fn send_payload_with_receipts(
        &mut self,
        payload: SymmetricMessagePayload,
        receipts: Vec<u32>,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let sym = SymmetricMessage {
            packet_id: self.next_packet_id,
            confirm_receipt: receipts,
            payload,
        };
        self.next_packet_id += 1;
        let bytes = bincode::serialize(&sym)?;
        send_symmetric(self.sock, self.gateway, self.outbound_key, &bytes)?;
        Ok(bytes.len())
    }

    fn send_payload(
        &mut self,
        payload: SymmetricMessagePayload,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let receipts = self.recent_receipts();
        self.send_payload_with_receipts(payload, receipts)?;
        Ok(())
    }

    fn send_connect_msg(&mut self, msg: ConnectMsg) -> Result<(), Box<dyn std::error::Error>> {
        let bytes = bincode::serialize(&NetMessage::V1(NetMessageV1::Connect(msg)))?;
        self.send_payload(SymmetricMessagePayload::ShortMessage { payload: bytes })
    }

    /// Decrypt and process one packet from the gateway. Returns whether the
    /// message was terminal for the current transaction.
    fn handle_packet(
        &mut self,
        packet: &[u8],
        from_addr: std::net::SocketAddr,
        tx: &Transaction,
        result: &mut QueryResult,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let plain = crate::transport::decrypt_symmetric_packet(packet, &self.inbound_cipher)?;
        let msg: SymmetricMessage = bincode::deserialize(&plain)?;
        if let SymmetricMessagePayload::Ping { sequence } = &msg.payload {
            self.received_ids.push(msg.packet_id);
            let sequence = *sequence;
            self.send_payload(SymmetricMessagePayload::Pong { sequence })?;
            vlog!("< gateway ping seq={sequence} > pong");
            return Ok(false);
        }
        self.received_ids.push(msg.packet_id);
        let terminal = handle_payload(
            &msg.payload,
            &mut self.streams,
            &mut self.stream_txs,
            &mut self.outgoing_acks,
            tx,
            from_addr,
            result,
        );
        for (id, stream_id) in std::mem::take(&mut self.outgoing_acks) {
            let ack = NetMessage::V1(NetMessageV1::Get(GetMsg::ResponseStreamingAck {
                id,
                stream_id,
            }));
            let bytes = bincode::serialize(&ack)?;
            self.send_payload(SymmetricMessagePayload::ShortMessage { payload: bytes })?;
            vlog!("> response_streaming_ack stream={}", stream_id.0);
        }
        // Ack anything we receive so the gateway doesn't retransmit forever.
        self.send_payload(SymmetricMessagePayload::NoOp)?;
        Ok(terminal)
    }
}

fn process_dial_events(
    events: Vec<dial::DialEvent>,
    exchange: &mut GatewayExchange<'_>,
    tx: Transaction,
    result: &mut QueryResult,
    last_error: &mut Option<String>,
) -> Result<bool, Box<dyn std::error::Error>> {
    for ev in events {
        match ev {
            dial::DialEvent::Connected(info) => {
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
                result.dial = Some(Ok(info));
                return Ok(true);
            }
            dial::DialEvent::Failed { addr, error } => {
                clog!("< dial {} peer={addr}: {error}", term::red("failed"));
                *last_error = Some(error);
                let failed = ConnectMsg::ConnectFailed {
                    id: tx,
                    failed_acceptor_addr: addr,
                };
                match exchange.send_connect_msg(failed) {
                    Ok(()) => clog!(
                        "> connect ConnectFailed tx={} failed_acceptor_addr={addr}",
                        tx.id
                    ),
                    Err(e) => vlog!("* ConnectFailed send error: {e}"),
                }
            }
        }
    }
    Ok(false)
}

fn run_connect_dial(
    gw: &Gateway,
    sock: &UdpSocket,
    tx: Transaction,
    joiner_secret: &StaticSecret,
    exchange: &mut GatewayExchange<'_>,
    timeout_secs: u64,
    dial: DialOptions,
) -> Result<QueryResult, Box<dyn std::error::Error>> {
    sock.set_read_timeout(Some(Duration::from_millis(40)))?;
    let response_deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut result = QueryResult {
        endpoint: Some(exchange.gateway.to_string()),
        ..Default::default()
    };
    let mut dialer = dial::Dialer::new(
        joiner_secret.clone(),
        dial.timeout,
        dial.interval,
        verbose(),
        &gw.label,
    );
    let mut dial_attempts_started = 0usize;
    let mut last_error: Option<String> = None;
    vlog!("* waiting for response ({timeout_secs}s)");

    loop {
        let now = std::time::Instant::now();
        let events = dialer.pump(sock, now);
        if process_dial_events(events, exchange, tx, &mut result, &mut last_error)? {
            return Ok(result);
        }
        if dial_attempts_started >= dial.attempts && !dialer.has_active() {
            result.dial = Some(Err(
                last_error.unwrap_or_else(|| dialer.failure_message(dial.timeout))
            ));
            return Ok(result);
        }
        if now >= response_deadline && !dialer.has_active() {
            if dial_attempts_started == 0 {
                if result.aborted || matches!(result.connect_status, Some(s) if s != "response") {
                    return Ok(result);
                }
                return Err("timed out waiting for response".into());
            }
            result.dial = Some(Err(
                last_error.unwrap_or_else(|| dialer.failure_message(dial.timeout))
            ));
            return Ok(result);
        }

        let (packet, from) = match crate::transport::recv_raw(sock) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                vlog!("* recv error: {e}");
                continue;
            }
        };

        if from == exchange.gateway {
            if now >= response_deadline {
                continue;
            }
            let terminal = match exchange.handle_packet(&packet, from, &tx, &mut result) {
                Ok(t) => t,
                Err(e) => {
                    vlog!("* recv packet error: {e}");
                    continue;
                }
            };
            let new_acceptors: Vec<PeerKeyLocation> = std::mem::take(&mut result.acceptors);
            for acceptor in new_acceptors {
                if dial_attempts_started >= dial.attempts {
                    vlog!(
                        "* ignoring extra CONNECT response: dial attempt limit {} reached",
                        dial.attempts
                    );
                    continue;
                }
                match dialer.add_acceptor(&acceptor, now) {
                    Ok(Some(_addr)) => {
                        dial_attempts_started += 1;
                        clog!("> dial acceptor=({})", fmt_peer(&acceptor));
                    }
                    Ok(None) => vlog!("* ignoring duplicate acceptor"),
                    Err(e) => clog!("* cannot dial acceptor: {e}"),
                }
            }
            if terminal
                && (result.aborted
                    || (result.connect_status != Some("response")
                        && dial_attempts_started == 0
                        && !dialer.has_active()))
            {
                return Ok(result);
            }
        } else {
            let events = dialer.handle_packet(sock, &packet, from, now);
            if process_dial_events(events, exchange, tx, &mut result, &mut last_error)? {
                return Ok(result);
            }
        }
    }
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
                            if connect_msg_tx(&connect).id != our_tx.id {
                                vlog!("< ignoring Connect message for stale tx");
                                return false;
                            }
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
                if outer == 0
                    && inner == 5
                    && let Ok(NetMessage::V1(NetMessageV1::Aborted(tx))) =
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
                // Background ring traffic (InterestSync, NeighborHosting,
                // etc.) is not part of this probe; ignore it quietly.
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

fn connect_msg_tx(msg: &ConnectMsg) -> Transaction {
    match msg {
        ConnectMsg::Request { id, .. }
        | ConnectMsg::Response { id, .. }
        | ConnectMsg::ObservedAddress { id, .. }
        | ConnectMsg::Rejected { id, .. }
        | ConnectMsg::ConnectFailed { id, .. } => *id,
    }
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
            if query.acceptors.is_empty() && query.connect_status != Some("response") {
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
            if query.acceptors.is_empty() && query.connect_status != Some("response") {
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

fn distribution_hash(mut h: u64) -> u64 {
    h = h.wrapping_mul(0x517cc1b727220a95);
    h ^= h >> 32;
    h = h.wrapping_mul(0x4cf5ad432745937f);
    h ^= h >> 28;
    h = h.wrapping_mul(0x2f38a814cad5c4ed);
    h ^= h >> 31;
    h
}

fn location_from_socket_addr(addr: &std::net::SocketAddr) -> f64 {
    use std::net::IpAddr;
    let input = match addr.ip() {
        IpAddr::V4(v4) => (u32::from(v4) & 0xFFFFFF00) as u64,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                (u32::from(v4) & 0xFFFFFF00) as u64
            } else {
                let seg = v6.segments();
                ((seg[0] as u64) << 32) | ((seg[1] as u64) << 16) | (seg[2] as u64)
            }
        }
    };
    distribution_hash(input) as f64 / u64::MAX as f64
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
