//! Direct transport dial to a CONNECT acceptor on the same UDP socket.
//!
//! After a CONNECT `Response`, the acceptor has registered an expected inbound
//! connection for our observed source address and joiner key, and is also
//! dialing us. This module attempts the normal Freenet UDP transport handshake
//! in both directions using the identity keypair from the CONNECT request.

use aes_gcm::Aes128Gcm;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::transport::{
    PROTOC_VERSION, build_intro, decrypt_intro, decrypt_symmetric_packet, getrandom,
    send_symmetric, symmetric_key,
};
use crate::wire::{
    OutboundConnection, OutboundConnectionV2, PeerAddr, PeerKeyLocation, SymmetricMessage,
    SymmetricMessagePayload,
};

pub struct DialInfo {
    pub remote_addr: SocketAddr,
    pub remote_pubkey: [u8; 32],
    pub observed_self_addr: Option<SocketAddr>,
    pub remote_version: Option<[u8; 8]>,
    pub via: &'static str,
    pub pong: bool,
}

fn log_line(verbose: bool, label: &str, args: std::fmt::Arguments<'_>) {
    if !verbose {
        return;
    }
    if label.is_empty() {
        eprintln!("{args}");
    } else {
        eprintln!("[{label}] {args}");
    }
}

const PING_SEQUENCE: u64 = 4242;

pub fn dial_acceptor(
    sock: &UdpSocket,
    acceptor: &PeerKeyLocation,
    joiner_secret: &StaticSecret,
    timeout: Duration,
    verbose: bool,
    label: &str,
) -> Result<DialInfo, String> {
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
    let remote_pub = PublicKey::from(remote_pubkey);

    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("set dial read timeout: {e}"))?;

    // Initiator side: we dial the acceptor.
    let mut outbound_in_key = [0u8; 16];
    getrandom(&mut outbound_in_key);
    let outbound_in_cipher = symmetric_key(&outbound_in_key).map_err(|e| e.to_string())?;
    let outbound_intro = build_intro(&remote_pub, &outbound_in_key)
        .map_err(|e| format!("build acceptor intro: {e}"))?;
    let mut outbound_out_key: Option<[u8; 16]> = None;
    let mut outbound_done = false;
    let mut outbound_observed_self = None;
    let mut outbound_remote_version = None;

    // Responder side: the acceptor also dials us with our joiner pubkey.
    let mut resp_in_key: Option<[u8; 16]> = None;
    let mut resp_out_key: Option<[u8; 16]> = None;
    let mut resp_ack_msg: Option<Vec<u8>> = None;
    let mut resp_done = false;

    let deadline = Instant::now() + timeout;
    let mut next_intro = Instant::now();
    loop {
        if Instant::now() >= deadline {
            break;
        }

        if !outbound_done && Instant::now() >= next_intro {
            match sock.send_to(&outbound_intro, remote_addr) {
                Ok(n) => log_line(
                    verbose,
                    label,
                    format_args!("> dial intro acceptor={remote_addr} bytes={n}"),
                ),
                Err(e) => log_line(verbose, label, format_args!("> dial intro send error: {e}")),
            }
            next_intro = Instant::now() + Duration::from_millis(200);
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
        if from != remote_addr {
            continue;
        }

        match packet.first().copied() {
            Some(crate::transport::PACKET_TYPE_INTRO) => {
                match decrypt_intro(joiner_secret, &packet) {
                    Ok((version, peer_out_key)) => {
                        log_line(
                            verbose,
                            label,
                            format_args!(
                                "< dial intro from={from} version={} peer_key={}",
                                hex::encode(&version),
                                hex::encode(peer_out_key)
                            ),
                        );
                        if resp_in_key.is_none() {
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
                            resp_in_key = Some(our_in);
                            resp_out_key = Some(peer_out_key);
                            resp_ack_msg = Some(ack_bytes);
                            log_line(
                                verbose,
                                label,
                                format_args!(
                                    "> dial responder ack to={from} inbound_key={}",
                                    hex::encode(our_in)
                                ),
                            );
                        }
                        let out_key_bytes = resp_out_key.expect("set with resp_in_key");
                        let out_cipher =
                            symmetric_key(&out_key_bytes).map_err(|e| e.to_string())?;
                        let ack_bytes = resp_ack_msg.as_ref().expect("set above");
                        if let Err(e) = send_symmetric(sock, from, &out_cipher, ack_bytes) {
                            log_line(
                                verbose,
                                label,
                                format_args!("> dial responder ack send error: {e}"),
                            );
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
                if !outbound_done {
                    if let Ok(plain) = decrypt_symmetric_packet(&packet, &outbound_in_cipher) {
                        if let Ok(msg) = bincode::deserialize::<SymmetricMessage>(&plain) {
                            match msg.payload {
                                SymmetricMessagePayload::AckConnection {
                                    result:
                                        Ok(OutboundConnection {
                                            key,
                                            remote_addr: observed_self,
                                        }),
                                } => {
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
                                        remote_addr,
                                        msg.packet_id,
                                        key,
                                        &outbound_in_key,
                                        verbose,
                                        label,
                                    )?;
                                    outbound_out_key = Some(key);
                                    outbound_observed_self = Some(observed_self);
                                    outbound_done = true;
                                }
                                SymmetricMessagePayload::AckConnectionV2 {
                                    connection:
                                        OutboundConnectionV2 {
                                            key,
                                            remote_addr: observed_self,
                                            protoc_version,
                                        },
                                } => {
                                    log_line(
                                        verbose,
                                        label,
                                        format_args!(
                                            "< dial ack_v2 from={from} key={} observed_self={observed_self} version={}",
                                            hex::encode(key),
                                            hex::encode(protoc_version)
                                        ),
                                    );
                                    send_dial_confirmation(
                                        sock,
                                        remote_addr,
                                        msg.packet_id,
                                        key,
                                        &outbound_in_key,
                                        verbose,
                                        label,
                                    )?;
                                    outbound_out_key = Some(key);
                                    outbound_observed_self = Some(observed_self);
                                    outbound_remote_version = Some(protoc_version);
                                    outbound_done = true;
                                }
                                SymmetricMessagePayload::AckConnection { result: Err(e) } => {
                                    return Err(format!("acceptor rejected connection: {e}"));
                                }
                                other => {
                                    log_line(
                                        verbose,
                                        label,
                                        format_args!("* dial unexpected payload: {other:?}"),
                                    );
                                }
                            }
                        }
                    }
                }

                if !resp_done {
                    if let Some(in_key) = resp_in_key {
                        if let Ok(in_cipher) = symmetric_key(&in_key) {
                            if let Ok(plain) = decrypt_symmetric_packet(&packet, &in_cipher) {
                                if let Ok(msg) = bincode::deserialize::<SymmetricMessage>(&plain) {
                                    match msg.payload {
                                        SymmetricMessagePayload::AckConnection {
                                            result: Ok(_),
                                        }
                                        | SymmetricMessagePayload::AckConnectionV2 { .. } => {
                                            log_line(
                                                verbose,
                                                label,
                                                format_args!(
                                                    "< dial responder confirmation from={from}"
                                                ),
                                            );
                                            resp_done = true;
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

        if outbound_done || resp_done {
            break;
        }
    }

    let (via, send_key_bytes, recv_key_bytes, observed_self_addr, remote_version) = if outbound_done
    {
        (
            "outbound-ack",
            outbound_out_key.expect("set with outbound_done"),
            outbound_in_key,
            outbound_observed_self,
            outbound_remote_version,
        )
    } else if resp_done {
        (
            "inbound-intro",
            resp_out_key.expect("set with responder ack"),
            resp_in_key.expect("set with responder ack"),
            None,
            None,
        )
    } else {
        return Err(format!(
            "direct dial to {remote_addr} timed out after {:.1}s",
            timeout.as_secs_f64()
        ));
    };

    let send_cipher = symmetric_key(&send_key_bytes).map_err(|e| e.to_string())?;
    let recv_cipher = symmetric_key(&recv_key_bytes).map_err(|e| e.to_string())?;
    let pong = verify_pong(
        sock,
        remote_addr,
        &send_cipher,
        &recv_cipher,
        verbose,
        label,
    );

    Ok(DialInfo {
        remote_addr,
        remote_pubkey,
        observed_self_addr,
        remote_version,
        via,
        pong,
    })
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
