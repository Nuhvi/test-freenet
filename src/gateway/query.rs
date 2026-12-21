//! Gateway handshake, request/round loop, and CONNECT dial orchestration.

use std::net::UdpSocket;
use std::time::Duration;

use x25519_dalek::{PublicKey, StaticSecret};

use crate::cli::RequestMode;
use crate::config::{DialOptions, Gateway, QueryOptions};
use crate::dial;
use crate::gateway::exchange::GatewayExchange;
use crate::log::verbose;
use crate::message::{Transaction, TransactionType};
use crate::operations::connect::wire::{ConnectMsg, PeerKeyLocation};
use crate::operations::connect::{self, fmt_peer};
use crate::operations::get;
use crate::query::QueryResult;
use crate::ring::location::location_from_socket_addr;
use crate::term;
use crate::transport::symmetric_message::{
    OutboundConnection, OutboundConnectionV2, SymmetricMessage, SymmetricMessagePayload,
};
use crate::transport::{
    build_intro, check_compatible, getrandom, recv_decrypted, recv_raw, send_symmetric,
    symmetric_key, version_summary,
};
use crate::{clog, vlog};

pub(crate) fn query_gateway(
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
                (tx, get::build_request(tx, *instance_id, htl))
            }
            RequestMode::Connect { .. } => {
                let tx = Transaction::new_random(TransactionType::Connect);
                let secret = joiner_secret
                    .as_ref()
                    .ok_or("missing joiner key for CONNECT")?;
                let public = PublicKey::from(secret);
                let desired_location =
                    resolved_connect_location.ok_or("missing resolved CONNECT location")?;
                let request = connect::build_request(tx, desired_location, *public.as_bytes(), htl);
                (tx, request)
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
            let (packet, from_addr) = match recv_raw(&sock) {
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

        let (packet, from) = match recv_raw(sock) {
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
