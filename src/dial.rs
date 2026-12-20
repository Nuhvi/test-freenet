//! Direct transport dial to one or more CONNECT acceptors on the same UDP socket.
//!
//! After a CONNECT `Response`, the acceptor has registered an expected inbound
//! connection for our observed source address and joiner key, and is also
//! dialing us. This module attempts the normal Freenet UDP transport handshake
//! in both directions using the identity keypair from the CONNECT request.

use aes_gcm::Aes128Gcm;
use std::collections::HashSet;
use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::transport::{
    PROTOC_VERSION, build_intro, check_compatible, decrypt_intro, decrypt_symmetric_packet,
    getrandom, send_symmetric, symmetric_key, version_summary,
};
use crate::wire::{
    OutboundConnection, OutboundConnectionV2, PeerAddr, PeerKeyLocation, SymmetricMessage,
    SymmetricMessagePayload,
};

#[derive(Clone, Copy, Default)]
pub struct DialDiagnostics {
    pub packets_received: u32,
    pub intros_sent: u32,
    pub intros_decrypted: u32,
    pub acks_received: u32,
    pub confirmations_received: u32,
    pub responder_acks_sent: u32,
    pub versions_rejected: u32,
}

impl fmt::Display for DialDiagnostics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sent={} recv={} intros={} acks={} confirms={} responder_acks={} ver_reject={}",
            self.intros_sent,
            self.packets_received,
            self.intros_decrypted,
            self.acks_received,
            self.confirmations_received,
            self.responder_acks_sent,
            self.versions_rejected
        )
    }
}

pub struct DialInfo {
    pub remote_addr: SocketAddr,
    pub remote_pubkey: [u8; 32],
    pub observed_self_addr: Option<SocketAddr>,
    pub remote_version: Option<[u8; 8]>,
    pub via: &'static str,
    pub pong: bool,
    pub diagnostics: DialDiagnostics,
}

struct TargetState {
    remote_addr: SocketAddr,
    remote_pubkey: [u8; 32],
    outbound_in_key: [u8; 16],
    outbound_intro: Vec<u8>,
    outbound_done: bool,
    outbound_observed_self: Option<SocketAddr>,
    outbound_remote_version: Option<[u8; 8]>,

    resp_in_key: Option<[u8; 16]>,
    resp_out_key: Option<[u8; 16]>,
    resp_ack_msg: Option<Vec<u8>>,
    resp_remote_version: Option<[u8; 8]>,
    resp_done: bool,

    reject_reason: Option<String>,
    diag: DialDiagnostics,
}

fn log_line(verbose: bool, label: &str, args: std::fmt::Arguments<'_>) {
    if !verbose {
        return;
    }
    eprintln!("{}", crate::term::labeled(label, args));
}

const PING_SEQUENCE: u64 = 4242;

fn parse_target(acceptor: &PeerKeyLocation) -> Result<(SocketAddr, [u8; 32]), String> {
    let remote_pubkey: [u8; 32] = acceptor.pub_key.0.as_slice().try_into().map_err(|_| {
        format!(
            "acceptor pubkey must be 32 bytes, got {}",
            acceptor.pub_key.0.len()
        )
    })?;
    let remote_addr = match &acceptor.peer_addr {
        PeerAddr::Known(addr) => *addr,
        PeerAddr::Unknown => return Err("acceptor has no known socket address".into()),
    };
    Ok((remote_addr, remote_pubkey))
}

pub fn dial_acceptors(
    sock: &UdpSocket,
    acceptors: &[PeerKeyLocation],
    joiner_secret: &StaticSecret,
    timeout: Duration,
    verbose: bool,
    label: &str,
) -> Result<DialInfo, String> {
    let mut states: Vec<TargetState> = Vec::new();
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    for acceptor in acceptors {
        let (remote_addr, remote_pubkey) = parse_target(acceptor)?;
        if !seen.insert(remote_addr) {
            continue;
        }
        let remote_pub = PublicKey::from(remote_pubkey);
        let mut outbound_in_key = [0u8; 16];
        getrandom(&mut outbound_in_key);
        let outbound_intro = build_intro(&remote_pub, &outbound_in_key)
            .map_err(|e| format!("build acceptor intro for {remote_addr}: {e}"))?;
        states.push(TargetState {
            remote_addr,
            remote_pubkey,
            outbound_in_key,
            outbound_intro,
            outbound_done: false,
            outbound_observed_self: None,
            outbound_remote_version: None,
            resp_in_key: None,
            resp_out_key: None,
            resp_ack_msg: None,
            resp_remote_version: None,
            resp_done: false,
            reject_reason: None,
            diag: DialDiagnostics::default(),
        });
    }
    if states.is_empty() {
        return Err("no acceptor addresses to dial".into());
    }

    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("set dial read timeout: {e}"))?;

    let deadline = Instant::now() + timeout;
    let mut next_intro = Instant::now();
    let mut selected: Option<(usize, [u8; 16], [u8; 16], &'static str)> = None;

    'dial: loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }

        if now >= next_intro {
            for st in &mut states {
                if st.outbound_done || st.resp_done {
                    continue;
                }
                match sock.send_to(&st.outbound_intro, st.remote_addr) {
                    Ok(n) => {
                        st.diag.intros_sent += 1;
                        log_line(
                            verbose,
                            label,
                            format_args!("> dial intro to={} bytes={n}", st.remote_addr),
                        );
                    }
                    Err(e) => log_line(
                        verbose,
                        label,
                        format_args!("> dial intro to={} send error: {e}", st.remote_addr),
                    ),
                }
            }
            next_intro = now + Duration::from_millis(200);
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
                log_line(verbose, label, format_args!("* dial recv error: {e}"));
                continue;
            }
        };
        let Some(idx) = states.iter().position(|s| s.remote_addr == from) else {
            continue;
        };
        let st = &mut states[idx];
        st.diag.packets_received += 1;

        match packet.first().copied() {
            Some(crate::transport::PACKET_TYPE_INTRO) => {
                match decrypt_intro(joiner_secret, &packet) {
                    Ok((version, peer_out_key)) => {
                        st.diag.intros_decrypted += 1;
                        let version_arr: Option<[u8; 8]> = version.as_slice().try_into().ok();
                        let compatibility = match version_arr {
                            Some(v) => check_compatible(&v).map(|info| (v, info)),
                            None => Err(format!("invalid version length {}", version.len())),
                        };
                        match compatibility {
                            Ok((_, info)) => {
                                st.resp_remote_version = version_arr;
                                log_line(
                                    verbose,
                                    label,
                                    format_args!(
                                        "< dial intro from={from} version={} peer_key={}",
                                        info,
                                        hex::encode(peer_out_key)
                                    ),
                                );
                                if st.resp_in_key.is_none() {
                                    let mut our_in = [0u8; 16];
                                    getrandom(&mut our_in);
                                    let ack = SymmetricMessage {
                                        packet_id: 0,
                                        confirm_receipt: Vec::new(),
                                        payload: SymmetricMessagePayload::AckConnectionV2 {
                                            connection: OutboundConnectionV2 {
                                                key: our_in,
                                                remote_addr: from,
                                                protoc_version: PROTOC_VERSION,
                                            },
                                        },
                                    };
                                    let ack_bytes = bincode::serialize(&ack)
                                        .map_err(|e| format!("serialize dial ack: {e}"))?;
                                    st.resp_in_key = Some(our_in);
                                    st.resp_out_key = Some(peer_out_key);
                                    st.resp_ack_msg = Some(ack_bytes);
                                    log_line(
                                        verbose,
                                        label,
                                        format_args!(
                                            "> dial responder ack to={from} inbound_key={}",
                                            hex::encode(our_in)
                                        ),
                                    );
                                }
                                let out_key_bytes = st.resp_out_key.expect("set with resp_in_key");
                                let out_cipher =
                                    symmetric_key(&out_key_bytes).map_err(|e| e.to_string())?;
                                let ack_bytes = st.resp_ack_msg.as_ref().expect("set above");
                                if let Err(e) = send_symmetric(sock, from, &out_cipher, ack_bytes) {
                                    log_line(
                                        verbose,
                                        label,
                                        format_args!(
                                            "> dial responder ack to={from} send error: {e}"
                                        ),
                                    );
                                } else {
                                    st.diag.responder_acks_sent += 1;
                                }
                            }
                            Err(e) => {
                                st.diag.versions_rejected += 1;
                                st.reject_reason = Some(e.clone());
                                let version_text = version_arr
                                    .map(|v| version_summary(&v))
                                    .unwrap_or_else(|| hex::encode(&version));
                                log_line(
                                    verbose,
                                    label,
                                    format_args!(
                                        "* dial intro from={from} version={version_text} rejected: {e}"
                                    ),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        log_line(
                            verbose,
                            label,
                            format_args!("* dial intro from {from} failed to decrypt: {e}"),
                        );
                    }
                }
            }
            Some(crate::transport::PACKET_TYPE_SYMMETRIC) => {
                if !st.outbound_done {
                    let in_cipher =
                        symmetric_key(&st.outbound_in_key).map_err(|e| e.to_string())?;
                    if let Ok(plain) = decrypt_symmetric_packet(&packet, &in_cipher) {
                        if let Ok(msg) = bincode::deserialize::<SymmetricMessage>(&plain) {
                            match msg.payload {
                                SymmetricMessagePayload::AckConnection {
                                    result:
                                        Ok(OutboundConnection {
                                            key,
                                            remote_addr: observed_self,
                                        }),
                                } => {
                                    st.diag.acks_received += 1;
                                    log_line(
                                        verbose,
                                        label,
                                        format_args!(
                                            "< dial ack from={from} key={} observed_self={observed_self}",
                                            hex::encode(key)
                                        ),
                                    );
                                    send_dial_confirmation(
                                        sock,
                                        st.remote_addr,
                                        msg.packet_id,
                                        key,
                                        &st.outbound_in_key,
                                        verbose,
                                        label,
                                    )?;
                                    st.outbound_observed_self = Some(observed_self);
                                    st.outbound_done = true;
                                    selected = Some((idx, key, st.outbound_in_key, "outbound-ack"));
                                    break 'dial;
                                }
                                SymmetricMessagePayload::AckConnectionV2 {
                                    connection:
                                        OutboundConnectionV2 {
                                            key,
                                            remote_addr: observed_self,
                                            protoc_version,
                                        },
                                } => {
                                    st.diag.acks_received += 1;
                                    match check_compatible(&protoc_version) {
                                        Ok(version) => {
                                            log_line(
                                                verbose,
                                                label,
                                                format_args!(
                                                    "< dial ack_v2 from={from} key={} observed_self={observed_self} version={}",
                                                    hex::encode(key),
                                                    version
                                                ),
                                            );
                                            send_dial_confirmation(
                                                sock,
                                                st.remote_addr,
                                                msg.packet_id,
                                                key,
                                                &st.outbound_in_key,
                                                verbose,
                                                label,
                                            )?;
                                            st.outbound_observed_self = Some(observed_self);
                                            st.outbound_remote_version = Some(protoc_version);
                                            st.outbound_done = true;
                                            selected = Some((
                                                idx,
                                                key,
                                                st.outbound_in_key,
                                                "outbound-ack",
                                            ));
                                            break 'dial;
                                        }
                                        Err(e) => {
                                            st.diag.versions_rejected += 1;
                                            st.reject_reason = Some(e.clone());
                                            log_line(
                                                verbose,
                                                label,
                                                format_args!(
                                                    "< dial ack_v2 from={from} version={} rejected: {e}",
                                                    version_summary(&protoc_version)
                                                ),
                                            );
                                        }
                                    }
                                }
                                SymmetricMessagePayload::AckConnection { result: Err(e) } => {
                                    st.reject_reason =
                                        Some(format!("acceptor rejected connection: {e}"));
                                    log_line(
                                        verbose,
                                        label,
                                        format_args!("* dial reject from={from}: {e}"),
                                    );
                                }
                                other => {
                                    log_line(
                                        verbose,
                                        label,
                                        format_args!(
                                            "* dial unexpected payload from={from}: {other:?}"
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }

                if !st.resp_done {
                    if let Some(in_key) = st.resp_in_key {
                        if let Ok(in_cipher) = symmetric_key(&in_key) {
                            if let Ok(plain) = decrypt_symmetric_packet(&packet, &in_cipher) {
                                if let Ok(msg) = bincode::deserialize::<SymmetricMessage>(&plain) {
                                    match msg.payload {
                                        SymmetricMessagePayload::AckConnection {
                                            result: Ok(_),
                                        }
                                        | SymmetricMessagePayload::AckConnectionV2 { .. } => {
                                            st.diag.confirmations_received += 1;
                                            log_line(
                                                verbose,
                                                label,
                                                format_args!(
                                                    "< dial responder confirmation from={from}"
                                                ),
                                            );
                                            st.resp_done = true;
                                            let send_key =
                                                st.resp_out_key.expect("set with responder ack");
                                            selected =
                                                Some((idx, send_key, in_key, "inbound-intro"));
                                            break 'dial;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let Some((idx, send_key_bytes, recv_key_bytes, via)) = selected else {
        return Err(format_dial_failure(&states, timeout));
    };
    let st = &states[idx];
    let send_cipher = symmetric_key(&send_key_bytes).map_err(|e| e.to_string())?;
    let recv_cipher = symmetric_key(&recv_key_bytes).map_err(|e| e.to_string())?;
    let pong = verify_pong(
        sock,
        st.remote_addr,
        &send_cipher,
        &recv_cipher,
        verbose,
        label,
    );

    Ok(DialInfo {
        remote_addr: st.remote_addr,
        remote_pubkey: st.remote_pubkey,
        observed_self_addr: st.outbound_observed_self,
        remote_version: st.outbound_remote_version.or(st.resp_remote_version),
        via,
        pong,
        diagnostics: st.diag,
    })
}

fn target_detail(s: &TargetState) -> String {
    let mut detail = format!("{}({})", s.remote_addr, s.diag);
    if let Some(reason) = &s.reject_reason {
        detail.push_str(&format!(" reason={reason}"));
    }
    detail
}

fn format_dial_failure(states: &[TargetState], timeout: Duration) -> String {
    if states.len() == 1 {
        return format!(
            "direct dial to {} timed out after {:.1}s: {}",
            states[0].remote_addr,
            timeout.as_secs_f64(),
            target_detail(&states[0])
        );
    }
    let details = states
        .iter()
        .map(target_detail)
        .collect::<Vec<_>>()
        .join("; ");
    format!(
        "direct dial to {} acceptors timed out after {:.1}s: {details}",
        states.len(),
        timeout.as_secs_f64()
    )
}

fn send_dial_confirmation(
    sock: &UdpSocket,
    remote_addr: SocketAddr,
    ack_packet_id: u32,
    outbound_key_bytes: [u8; 16],
    inbound_key_bytes: &[u8; 16],
    verbose: bool,
    label: &str,
) -> Result<(), String> {
    let outbound_key = symmetric_key(&outbound_key_bytes).map_err(|e| e.to_string())?;
    let confirm = SymmetricMessage {
        packet_id: 0,
        confirm_receipt: vec![ack_packet_id],
        payload: SymmetricMessagePayload::AckConnection {
            result: Ok(OutboundConnection {
                key: *inbound_key_bytes,
                remote_addr,
            }),
        },
    };
    let bytes = bincode::serialize(&confirm).map_err(|e| format!("serialize confirm: {e}"))?;
    send_symmetric(sock, remote_addr, &outbound_key, &bytes)
        .map_err(|e| format!("send dial confirmation: {e}"))?;
    log_line(
        verbose,
        label,
        format_args!(
            "> dial confirmation sent to={remote_addr} inbound_key={}",
            hex::encode(inbound_key_bytes)
        ),
    );
    Ok(())
}

fn verify_pong(
    sock: &UdpSocket,
    remote_addr: SocketAddr,
    send_cipher: &Aes128Gcm,
    recv_cipher: &Aes128Gcm,
    verbose: bool,
    label: &str,
) -> bool {
    let ping = SymmetricMessage {
        packet_id: 1,
        confirm_receipt: Vec::new(),
        payload: SymmetricMessagePayload::Ping {
            sequence: PING_SEQUENCE,
        },
    };
    let ping_bytes = match bincode::serialize(&ping) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let verify_deadline = Instant::now() + Duration::from_millis(900);
    let mut next_ping = Instant::now() + Duration::from_millis(50);
    while Instant::now() < verify_deadline {
        if Instant::now() >= next_ping {
            if send_symmetric(sock, remote_addr, send_cipher, &ping_bytes).is_err() {
                return false;
            }
            log_line(
                verbose,
                label,
                format_args!("> dial ping to={remote_addr} seq={PING_SEQUENCE}"),
            );
            next_ping = Instant::now() + Duration::from_millis(250);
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
            Err(_) => continue,
        };
        if from != remote_addr {
            continue;
        }
        if let Ok(plain) = decrypt_symmetric_packet(&packet, recv_cipher) {
            if let Ok(msg) = bincode::deserialize::<SymmetricMessage>(&plain) {
                match msg.payload {
                    SymmetricMessagePayload::Pong { sequence } if sequence == PING_SEQUENCE => {
                        log_line(
                            verbose,
                            label,
                            format_args!("< dial pong from={remote_addr} seq={sequence}"),
                        );
                        return true;
                    }
                    SymmetricMessagePayload::Ping { sequence } => {
                        let pong = SymmetricMessage {
                            packet_id: 2,
                            confirm_receipt: Vec::new(),
                            payload: SymmetricMessagePayload::Pong { sequence },
                        };
                        if let Ok(bytes) = bincode::serialize(&pong) {
                            let _ = send_symmetric(sock, remote_addr, send_cipher, &bytes);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    log_line(
        verbose,
        label,
        format_args!("< dial no pong from={remote_addr}"),
    );
    false
}
