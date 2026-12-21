//! Incremental direct transport dialer for CONNECT acceptors.
//!
//! The caller owns the UDP socket and multiplexes gateway packets and target
//! packets into the same loop. This lets new CONNECT `Response`s be added to
//! the dial pool while earlier acceptors are still being dialed/verified.

use std::collections::HashSet;
use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::operations::connect::wire::{PeerAddr, PeerKeyLocation};
use crate::transport::symmetric_message::{
    OutboundConnection, OutboundConnectionV2, SymmetricMessage, SymmetricMessagePayload,
};
use crate::transport::{
    PACKET_TYPE_INTRO, PACKET_TYPE_SYMMETRIC, PROTOC_VERSION, build_intro, check_compatible,
    decrypt_intro, decrypt_symmetric_packet, getrandom, send_symmetric, symmetric_key,
    version_summary,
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

pub enum DialEvent {
    Connected(DialInfo),
    Failed { addr: SocketAddr, error: String },
}

#[derive(Clone)]
struct VerifyCandidate {
    send_key_bytes: [u8; 16],
    recv_key_bytes: [u8; 16],
    resend: Option<Vec<u8>>,
}

struct VerifyState {
    candidates: Vec<VerifyCandidate>,
    deadline: Instant,
    next_ping: Instant,
    next_resend: Instant,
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

    deadline: Instant,
    next_intro: Instant,
    verification: Option<VerifyState>,
    via: Option<&'static str>,
    finished: bool,
}

const PING_SEQUENCE: u64 = 4242;
const VERIFY_WINDOW: Duration = Duration::from_millis(1200);
const PING_INTERVAL: Duration = Duration::from_millis(200);
const RESEND_INTERVAL: Duration = Duration::from_millis(300);

pub struct Dialer {
    states: Vec<TargetState>,
    seen: HashSet<SocketAddr>,
    joiner_secret: StaticSecret,
    timeout: Duration,
    interval: Duration,
    verbose: bool,
    label: String,
}

fn log_line(verbose: bool, label: &str, args: fmt::Arguments<'_>) {
    if !verbose {
        return;
    }
    eprintln!("{}", crate::term::labeled(label, args));
}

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

impl Dialer {
    pub fn new(
        joiner_secret: StaticSecret,
        timeout: Duration,
        interval: Duration,
        verbose: bool,
        label: &str,
    ) -> Self {
        Self {
            states: Vec::new(),
            seen: HashSet::new(),
            joiner_secret,
            timeout,
            interval,
            verbose,
            label: label.to_owned(),
        }
    }

    pub fn has_active(&self) -> bool {
        self.states.iter().any(|s| !s.finished)
    }

    /// Add an acceptor and start its handshake clock immediately.
    pub fn add_acceptor(
        &mut self,
        acceptor: &PeerKeyLocation,
        now: Instant,
    ) -> Result<Option<SocketAddr>, String> {
        let (remote_addr, remote_pubkey) = parse_target(acceptor)?;
        if !self.seen.insert(remote_addr) {
            return Ok(None);
        }
        let remote_pub = PublicKey::from(remote_pubkey);
        let mut outbound_in_key = [0u8; 16];
        getrandom(&mut outbound_in_key);
        let outbound_intro = build_intro(&remote_pub, &outbound_in_key)
            .map_err(|e| format!("build acceptor intro for {remote_addr}: {e}"))?;
        self.states.push(TargetState {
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
            deadline: now + self.timeout,
            next_intro: now,
            verification: None,
            via: None,
            finished: false,
        });
        Ok(Some(remote_addr))
    }

    /// Send scheduled intros/pings, and report targets that timed out or
    /// failed verification.
    pub fn pump(&mut self, sock: &UdpSocket, now: Instant) -> Vec<DialEvent> {
        let mut events = Vec::new();
        let verbose = self.verbose;
        let label = self.label.clone();
        let timeout = self.timeout;
        let interval = self.interval;
        for st in &mut self.states {
            if st.finished {
                continue;
            }
            if let Some(v) = st.verification.as_mut() {
                if now >= v.deadline {
                    st.finished = true;
                    st.reject_reason = Some("handshake completed but no pong".into());
                    log_line(
                        verbose,
                        &label,
                        format_args!("< dial no pong from={}", st.remote_addr),
                    );
                    events.push(DialEvent::Failed {
                        addr: st.remote_addr,
                        error: format!(
                            "direct dial to {} timed out after {:.1}s: {}",
                            st.remote_addr,
                            timeout.as_secs_f64(),
                            target_detail(st)
                        ),
                    });
                    continue;
                }
                if now >= v.next_ping {
                    let ping = SymmetricMessage {
                        packet_id: 1,
                        confirm_receipt: Vec::new(),
                        payload: SymmetricMessagePayload::Ping {
                            sequence: PING_SEQUENCE,
                        },
                    };
                    if let Ok(ping_bytes) = bincode::serialize(&ping) {
                        let mut sent_keys: Vec<[u8; 16]> = Vec::new();
                        for c in &v.candidates {
                            if sent_keys.contains(&c.send_key_bytes) {
                                continue;
                            }
                            sent_keys.push(c.send_key_bytes);
                            if let Ok(send_cipher) = symmetric_key(&c.send_key_bytes) {
                                if send_symmetric(sock, st.remote_addr, &send_cipher, &ping_bytes)
                                    .is_err()
                                {
                                    log_line(
                                        verbose,
                                        &label,
                                        format_args!(
                                            "> dial ping to={} send error",
                                            st.remote_addr
                                        ),
                                    );
                                } else {
                                    log_line(
                                        verbose,
                                        &label,
                                        format_args!(
                                            "> dial ping to={} seq={PING_SEQUENCE}",
                                            st.remote_addr
                                        ),
                                    );
                                }
                            }
                        }
                    }
                    v.next_ping = now + PING_INTERVAL;
                }
                if now >= v.next_resend {
                    for c in &v.candidates {
                        if let Some(payload) = c.resend.as_deref()
                            && let Ok(send_cipher) = symmetric_key(&c.send_key_bytes)
                        {
                            let _ = send_symmetric(sock, st.remote_addr, &send_cipher, payload);
                            log_line(
                                verbose,
                                &label,
                                format_args!("> dial confirmation retry to={}", st.remote_addr),
                            );
                        }
                    }
                    v.next_resend = now + RESEND_INTERVAL;
                }
                continue;
            }
            if now >= st.deadline {
                st.finished = true;
                if st.reject_reason.is_none() {
                    st.reject_reason =
                        Some(format!("timed out after {:.1}s", timeout.as_secs_f64()));
                }
                log_line(
                    verbose,
                    &label,
                    format_args!("< dial failed from={} reason={}", st.remote_addr, st.diag),
                );
                events.push(DialEvent::Failed {
                    addr: st.remote_addr,
                    error: format!(
                        "direct dial to {} timed out after {:.1}s: {}",
                        st.remote_addr,
                        timeout.as_secs_f64(),
                        target_detail(st)
                    ),
                });
                continue;
            }
            if now >= st.next_intro {
                match sock.send_to(&st.outbound_intro, st.remote_addr) {
                    Ok(n) => {
                        st.diag.intros_sent += 1;
                        if st.diag.intros_sent == 1 || st.diag.intros_sent % 5 == 0 {
                            log_line(
                                verbose,
                                &label,
                                format_args!(
                                    "> dial intro to={} attempt={} bytes={n}",
                                    st.remote_addr, st.diag.intros_sent
                                ),
                            );
                        }
                    }
                    Err(e) => log_line(
                        verbose,
                        &label,
                        format_args!("> dial intro to={} send error: {e}", st.remote_addr),
                    ),
                }
                st.next_intro = now + interval;
            }
        }
        events
    }

    pub fn handle_packet(
        &mut self,
        sock: &UdpSocket,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Vec<DialEvent> {
        let Some(idx) = self
            .states
            .iter()
            .position(|s| s.remote_addr == from && !s.finished)
        else {
            return Vec::new();
        };
        let mut events = Vec::new();
        let verbose = self.verbose;
        let label = self.label.clone();
        let secret = self.joiner_secret.clone();
        let st = &mut self.states[idx];
        st.diag.packets_received += 1;

        if st.verification.is_some() {
            let candidates = match st.verification.as_ref() {
                Some(v) => v.candidates.clone(),
                None => return events,
            };
            // Probe candidate receive keys, plus the raw handshake keys we
            // learned: the peer may have completed the opposite handshake path
            // and send its ack/confirmation under one of those.
            let mut probe_keys: Vec<[u8; 16]> = Vec::new();
            for c in &candidates {
                if !probe_keys.contains(&c.recv_key_bytes) {
                    probe_keys.push(c.recv_key_bytes);
                }
            }
            if !probe_keys.contains(&st.outbound_in_key) {
                probe_keys.push(st.outbound_in_key);
            }
            if let Some(ri) = st.resp_in_key
                && !probe_keys.contains(&ri)
            {
                probe_keys.push(ri);
            }
            for recv_key_bytes in probe_keys {
                let Ok(recv_cipher) = symmetric_key(&recv_key_bytes) else {
                    continue;
                };
                let Ok(plain) = decrypt_symmetric_packet(packet, &recv_cipher) else {
                    continue;
                };
                let Ok(msg) = bincode::deserialize::<SymmetricMessage>(&plain) else {
                    continue;
                };
                let SymmetricMessage {
                    packet_id: msg_packet_id,
                    payload,
                    ..
                } = msg;
                match payload {
                    SymmetricMessagePayload::Pong { sequence } if sequence == PING_SEQUENCE => {
                        log_line(
                            verbose,
                            &label,
                            format_args!("< dial pong from={from} seq={sequence}"),
                        );
                        let info = DialInfo {
                            remote_addr: st.remote_addr,
                            remote_pubkey: st.remote_pubkey,
                            observed_self_addr: st.outbound_observed_self,
                            remote_version: st.outbound_remote_version.or(st.resp_remote_version),
                            via: st.via.unwrap_or("unknown"),
                            pong: true,
                            diagnostics: st.diag,
                        };
                        st.finished = true;
                        events.push(DialEvent::Connected(info));
                        return events;
                    }
                    SymmetricMessagePayload::Ping { sequence } => {
                        let pong = SymmetricMessage {
                            packet_id: 2,
                            confirm_receipt: Vec::new(),
                            payload: SymmetricMessagePayload::Pong { sequence },
                        };
                        if let Ok(bytes) = bincode::serialize(&pong) {
                            let send_key = candidates
                                .iter()
                                .find(|c| c.recv_key_bytes == recv_key_bytes)
                                .map(|c| c.send_key_bytes)
                                .or_else(|| {
                                    (Some(recv_key_bytes) == st.resp_in_key)
                                        .then_some(st.resp_out_key)
                                        .flatten()
                                });
                            if let Some(send_key) = send_key
                                && let Ok(send_cipher) = symmetric_key(&send_key)
                            {
                                let _ = send_symmetric(sock, from, &send_cipher, &bytes);
                            }
                        }
                        return events;
                    }
                    SymmetricMessagePayload::AckConnection {
                        result:
                            Ok(OutboundConnection {
                                key,
                                remote_addr: observed_self,
                            }),
                    } => {
                        st.diag.acks_received += 1;
                        match send_dial_confirmation(
                            sock,
                            st.remote_addr,
                            msg_packet_id,
                            key,
                            &st.outbound_in_key,
                            verbose,
                            &label,
                        ) {
                            Ok(confirmation) => {
                                log_line(
                                    verbose,
                                    &label,
                                    format_args!(
                                        "< dial verify ack from={from} key={} observed_self={observed_self}",
                                        hex::encode(key)
                                    ),
                                );
                                let via = st.via.unwrap_or("outbound-ack");
                                add_verification(
                                    st,
                                    now,
                                    via,
                                    VerifyCandidate {
                                        send_key_bytes: key,
                                        recv_key_bytes,
                                        resend: Some(confirmation),
                                    },
                                );
                                if let Some(v) = st.verification.as_mut() {
                                    v.next_ping = v.next_ping.min(now);
                                }
                            }
                            Err(e) => log_line(
                                verbose,
                                &label,
                                format_args!("* dial verify confirmation send error: {e}"),
                            ),
                        }
                        return events;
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
                            Ok(version) => match send_dial_confirmation(
                                sock,
                                st.remote_addr,
                                msg_packet_id,
                                key,
                                &st.outbound_in_key,
                                verbose,
                                &label,
                            ) {
                                Ok(confirmation) => {
                                    log_line(
                                        verbose,
                                        &label,
                                        format_args!(
                                            "< dial verify ack_v2 from={from} key={} observed_self={observed_self} version={version}",
                                            hex::encode(key)
                                        ),
                                    );
                                    let via = st.via.unwrap_or("outbound-ack");
                                    add_verification(
                                        st,
                                        now,
                                        via,
                                        VerifyCandidate {
                                            send_key_bytes: key,
                                            recv_key_bytes,
                                            resend: Some(confirmation),
                                        },
                                    );
                                    if let Some(v) = st.verification.as_mut() {
                                        v.next_ping = v.next_ping.min(now);
                                    }
                                }
                                Err(e) => log_line(
                                    verbose,
                                    &label,
                                    format_args!("* dial verify confirmation send error: {e}"),
                                ),
                            },
                            Err(e) => {
                                st.diag.versions_rejected += 1;
                                log_line(
                                    verbose,
                                    &label,
                                    format_args!(
                                        "< dial verify ack_v2 from={from} version={} rejected: {e}",
                                        version_summary(&protoc_version)
                                    ),
                                );
                            }
                        }
                        return events;
                    }
                    SymmetricMessagePayload::AckConnection { result: Err(e) } => {
                        log_line(
                            verbose,
                            &label,
                            format_args!("* dial verify reject from={from}: {e}"),
                        );
                        return events;
                    }
                    // Established ring/stream traffic is expected after the
                    // peer accepts the handshake; ignore it while verifying.
                    _ => return events,
                }
            }
            return events;
        }

        match packet.first().copied() {
            Some(PACKET_TYPE_INTRO) => match decrypt_intro(&secret, packet) {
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
                                &label,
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
                                match bincode::serialize(&ack) {
                                    Ok(ack_bytes) => {
                                        st.resp_in_key = Some(our_in);
                                        st.resp_out_key = Some(peer_out_key);
                                        st.resp_ack_msg = Some(ack_bytes);
                                        log_line(
                                            verbose,
                                            &label,
                                            format_args!(
                                                "> dial responder ack to={from} inbound_key={}",
                                                hex::encode(our_in)
                                            ),
                                        );
                                    }
                                    Err(e) => {
                                        log_line(
                                            verbose,
                                            &label,
                                            format_args!("* serialize dial ack: {e}"),
                                        );
                                    }
                                }
                            }
                            if let (Some(out_key), Some(ack_bytes)) =
                                (st.resp_out_key, st.resp_ack_msg.as_ref())
                            {
                                match symmetric_key(&out_key) {
                                    Ok(out_cipher) => {
                                        if let Err(e) =
                                            send_symmetric(sock, from, &out_cipher, ack_bytes)
                                        {
                                            log_line(
                                                verbose,
                                                &label,
                                                format_args!(
                                                    "> dial responder ack to={from} send error: {e}"
                                                ),
                                            );
                                        } else {
                                            st.diag.responder_acks_sent += 1;
                                        }
                                    }
                                    Err(e) => log_line(
                                        verbose,
                                        &label,
                                        format_args!("* dial responder key error: {e}"),
                                    ),
                                }
                            }
                        }
                        Err(e) => {
                            st.diag.versions_rejected += 1;
                            st.reject_reason = Some(e.clone());
                            st.finished = true;
                            let version_text = version_arr
                                .map(|v| version_summary(&v))
                                .unwrap_or_else(|| hex::encode(&version));
                            log_line(
                                verbose,
                                &label,
                                format_args!(
                                    "* dial intro from={from} version={version_text} rejected: {e}"
                                ),
                            );
                            events.push(DialEvent::Failed {
                                addr: from,
                                error: format!("direct dial to {from} rejected: {e}"),
                            });
                        }
                    }
                }
                Err(e) => log_line(
                    verbose,
                    &label,
                    format_args!("* dial intro from {from} failed to decrypt: {e}"),
                ),
            },
            Some(PACKET_TYPE_SYMMETRIC) => {
                if !st.outbound_done
                    && let Ok(in_cipher) = symmetric_key(&st.outbound_in_key)
                    && let Ok(plain) = decrypt_symmetric_packet(packet, &in_cipher)
                    && let Ok(msg) = bincode::deserialize::<SymmetricMessage>(&plain)
                {
                    let SymmetricMessage {
                        packet_id: msg_packet_id,
                        payload,
                        ..
                    } = msg;
                    match payload {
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
                                &label,
                                format_args!(
                                    "< dial ack from={from} key={} observed_self={observed_self}",
                                    hex::encode(key)
                                ),
                            );
                            match send_dial_confirmation(
                                sock,
                                st.remote_addr,
                                msg_packet_id,
                                key,
                                &st.outbound_in_key,
                                verbose,
                                &label,
                            ) {
                                Ok(confirmation) => {
                                    st.outbound_observed_self = Some(observed_self);
                                    st.outbound_done = true;
                                    add_verification(
                                        st,
                                        now,
                                        "outbound-ack",
                                        VerifyCandidate {
                                            send_key_bytes: key,
                                            recv_key_bytes: st.outbound_in_key,
                                            resend: Some(confirmation),
                                        },
                                    );
                                }
                                Err(e) => {
                                    st.reject_reason = Some(e.clone());
                                    st.finished = true;
                                    events.push(DialEvent::Failed {
                                        addr: st.remote_addr,
                                        error: format!(
                                            "direct dial to {} failed: {e}",
                                            st.remote_addr
                                        ),
                                    });
                                }
                            }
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
                                        &label,
                                        format_args!(
                                            "< dial ack_v2 from={from} key={} observed_self={observed_self} version={version}",
                                            hex::encode(key)
                                        ),
                                    );
                                    match send_dial_confirmation(
                                        sock,
                                        st.remote_addr,
                                        msg_packet_id,
                                        key,
                                        &st.outbound_in_key,
                                        verbose,
                                        &label,
                                    ) {
                                        Ok(confirmation) => {
                                            st.outbound_observed_self = Some(observed_self);
                                            st.outbound_remote_version = Some(protoc_version);
                                            st.outbound_done = true;
                                            add_verification(
                                                st,
                                                now,
                                                "outbound-ack",
                                                VerifyCandidate {
                                                    send_key_bytes: key,
                                                    recv_key_bytes: st.outbound_in_key,
                                                    resend: Some(confirmation),
                                                },
                                            );
                                        }
                                        Err(e) => {
                                            st.reject_reason = Some(e.clone());
                                            st.finished = true;
                                            events.push(DialEvent::Failed {
                                                addr: st.remote_addr,
                                                error: format!(
                                                    "direct dial to {} failed: {e}",
                                                    st.remote_addr
                                                ),
                                            });
                                        }
                                    }
                                }
                                Err(e) => {
                                    st.diag.versions_rejected += 1;
                                    st.reject_reason = Some(e.clone());
                                    st.finished = true;
                                    log_line(
                                        verbose,
                                        &label,
                                        format_args!(
                                            "< dial ack_v2 from={from} version={} rejected: {e}",
                                            version_summary(&protoc_version)
                                        ),
                                    );
                                    events.push(DialEvent::Failed {
                                        addr: st.remote_addr,
                                        error: format!(
                                            "direct dial to {} rejected: {e}",
                                            st.remote_addr
                                        ),
                                    });
                                }
                            }
                        }
                        SymmetricMessagePayload::AckConnection { result: Err(e) } => {
                            st.reject_reason = Some(format!("acceptor rejected connection: {e}"));
                            st.finished = true;
                            log_line(
                                verbose,
                                &label,
                                format_args!("* dial reject from={from}: {e}"),
                            );
                            events.push(DialEvent::Failed {
                                addr: st.remote_addr,
                                error: format!("direct dial to {} rejected: {e}", st.remote_addr),
                            });
                        }
                        other => log_line(
                            verbose,
                            &label,
                            format_args!(
                                "* dial unexpected from={from} payload={}",
                                payload_kind(&other)
                            ),
                        ),
                    }
                }

                if !st.resp_done
                    && !st.finished
                    && let Some(in_key) = st.resp_in_key
                    && let Ok(in_cipher) = symmetric_key(&in_key)
                    && let Ok(plain) = decrypt_symmetric_packet(packet, &in_cipher)
                    && let Ok(msg) = bincode::deserialize::<SymmetricMessage>(&plain)
                {
                    match msg.payload {
                        SymmetricMessagePayload::AckConnection { result: Ok(_) }
                        | SymmetricMessagePayload::AckConnectionV2 { .. } => {
                            st.diag.confirmations_received += 1;
                            log_line(
                                verbose,
                                &label,
                                format_args!("< dial responder confirmation from={from}"),
                            );
                            st.resp_done = true;
                            if let Some(send_key) = st.resp_out_key {
                                add_verification(
                                    st,
                                    now,
                                    "inbound-intro",
                                    VerifyCandidate {
                                        send_key_bytes: send_key,
                                        recv_key_bytes: in_key,
                                        resend: None,
                                    },
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        events
    }

    pub fn failure_message(&self, timeout: Duration) -> String {
        if self.states.is_empty() {
            return "no acceptor addresses to dial".into();
        }
        if self.states.len() == 1 {
            return format!(
                "direct dial to {} timed out after {:.1}s: {}",
                self.states[0].remote_addr,
                timeout.as_secs_f64(),
                target_detail(&self.states[0])
            );
        }
        let details = self
            .states
            .iter()
            .map(target_detail)
            .collect::<Vec<_>>()
            .join("; ");
        format!(
            "direct dial to {} acceptors failed after {:.1}s: {details}",
            self.states.len(),
            timeout.as_secs_f64()
        )
    }
}

fn add_verification(
    st: &mut TargetState,
    now: Instant,
    via: &'static str,
    primary: VerifyCandidate,
) {
    if let Some(v) = st.verification.as_mut() {
        if !v.candidates.iter().any(|c| {
            c.send_key_bytes == primary.send_key_bytes && c.recv_key_bytes == primary.recv_key_bytes
        }) {
            v.candidates.push(primary);
        }
        return;
    }
    let mut candidates = vec![primary];
    if let (Some(ri), Some(ro)) = (st.resp_in_key, st.resp_out_key)
        && !candidates
            .iter()
            .any(|c| c.send_key_bytes == ro && c.recv_key_bytes == ri)
    {
        candidates.push(VerifyCandidate {
            send_key_bytes: ro,
            recv_key_bytes: ri,
            resend: st.resp_ack_msg.clone(),
        });
    }
    if st.via.is_none() {
        st.via = Some(via);
    }
    st.verification = Some(VerifyState {
        candidates,
        deadline: now + VERIFY_WINDOW,
        next_ping: now,
        next_resend: now + Duration::from_millis(250),
    });
}

fn target_detail(s: &TargetState) -> String {
    let mut detail = format!("{}({})", s.remote_addr, s.diag);
    if let Some(reason) = &s.reject_reason {
        detail.push_str(&format!(" reason={reason}"));
    }
    detail
}

fn send_dial_confirmation(
    sock: &UdpSocket,
    remote_addr: SocketAddr,
    ack_packet_id: u32,
    outbound_key_bytes: [u8; 16],
    inbound_key_bytes: &[u8; 16],
    verbose: bool,
    label: &str,
) -> Result<Vec<u8>, String> {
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
    Ok(bytes)
}

fn payload_kind(payload: &SymmetricMessagePayload) -> &'static str {
    match payload {
        SymmetricMessagePayload::AckConnection { .. } => "AckConnection",
        SymmetricMessagePayload::ShortMessage { .. } => "ShortMessage",
        SymmetricMessagePayload::StreamFragment { .. } => "StreamFragment",
        SymmetricMessagePayload::NoOp => "NoOp",
        SymmetricMessagePayload::Ping { .. } => "Ping",
        SymmetricMessagePayload::Pong { .. } => "Pong",
        SymmetricMessagePayload::AckConnectionV2 { .. } => "AckConnectionV2",
        SymmetricMessagePayload::Upgrade(_) => "Upgrade",
    }
}
