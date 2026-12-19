mod wire;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _, Nonce as ChaNonce};
use std::net::UdpSocket;
use std::time::Duration;
use wire::{
    GetMsg, GetMsgResult, NetMessage, NetMessageV1, OutboundConnection, OutboundConnectionV2,
    SymmetricMessage, SymmetricMessagePayload, Transaction, TransactionType, VisitedPeers,
};
use x25519_dalek::{PublicKey, StaticSecret};

// Gateway: gw1.freenet.org
const GATEWAY_ADDR: &str = "5.9.111.215:31337";
const GATEWAY_PUBKEY_HEX: &str = "25836988b1d2449f7971a3c553dc896619a170d9c6ad46e75c2443778d70585a";

// Protocol version 0.2.178, min compatible 0.2.157, format 1
const PROTOC_VERSION: [u8; 8] = [0xFF, 0, 2, 0, 178, 0, 157, 1];

const PACKET_TYPE_INTRO: u8 = 0x01;
const PACKET_TYPE_SYMMETRIC: u8 = 0x02;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const MAX_PACKET: usize = 1200;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let gateway: std::net::SocketAddr = GATEWAY_ADDR.parse()?;
    let gateway_pub_bytes = hex::decode(GATEWAY_PUBKEY_HEX)?;
    let gateway_pub = PublicKey::from(<[u8; 32]>::try_from(gateway_pub_bytes.as_slice())?);

    // The symmetric key the gateway will use to SEND to us (we decrypt with this).
    let mut inbound_sym_key_bytes = [0u8; 16];
    getrandom(&mut inbound_sym_key_bytes);

    // Build intro: version(8) || inbound_symmetric_key(16)
    let mut plaintext = [0u8; 24];
    plaintext[..8].copy_from_slice(&PROTOC_VERSION);
    plaintext[8..].copy_from_slice(&inbound_sym_key_bytes);

    let mut ephemeral_bytes = [0u8; 32];
    getrandom(&mut ephemeral_bytes);
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(&gateway_pub);
    if !shared.was_contributory() {
        return Err("DH was not contributory".into());
    }
    let cipher = ChaCha20Poly1305::new(shared.as_bytes().into());
    let ct = cipher
        .encrypt(&ChaNonce::default(), plaintext.as_ref())
        .map_err(|e| format!("encrypt: {e}"))?;

    let mut intro_packet = Vec::with_capacity(1 + 32 + ct.len());
    intro_packet.push(PACKET_TYPE_INTRO);
    intro_packet.extend_from_slice(ephemeral_public.as_bytes());
    intro_packet.extend_from_slice(&ct);

    println!("gateway: {gateway}");
    println!("local inbound key: {}", hex::encode(inbound_sym_key_bytes));

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    let local = sock.local_addr()?;
    println!("local: {local}");

    for i in 0..3 {
        let n = sock.send_to(&intro_packet, gateway)?;
        println!("sent intro attempt {i}: {n} bytes");
        std::thread::sleep(Duration::from_millis(150));
    }

    // --- receive ack ---
    let (ack_plain, from) = recv_decrypted(&sock, &inbound_sym_key_bytes)?;
    println!("\nreceived ack from {from} ({} bytes plaintext)", ack_plain.len());
    let ack_msg: SymmetricMessage = bincode::deserialize(&ack_plain)?;
    println!("  packet_id: {}", ack_msg.packet_id);
    println!("  confirm_receipt: {:?}", ack_msg.confirm_receipt);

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

    println!("  gateway outbound key: {}", hex::encode(outbound_key_bytes));
    println!("  our observed addr: {remote_addr}");
    if let Some(v) = remote_version {
        println!("  gateway protoc version: {}", hex::encode(v));
    }

    let outbound_key = Aes128Gcm::new_from_slice(&outbound_key_bytes)
        .map_err(|e| format!("bad outbound key: {e}"))?;
    let _inbound_key = Aes128Gcm::new_from_slice(&inbound_sym_key_bytes)
        .map_err(|e| format!("bad inbound key: {e}"))?;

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
    println!("\nsent handshake ack back ({} bytes payload)", ack_bytes.len());

    // --- send a GET request for a random (likely-nonexistent) contract ---
    let tx = Transaction::new_random(TransactionType::Get);
    let instance_id: [u8; 32] = {
        let mut b = [0u8; 32];
        getrandom(&mut b);
        b
    };
    let get_req = NetMessage::V1(NetMessageV1::Get(GetMsg::Request {
        id: tx,
        instance_id: freenet_stdlib::prelude::ContractInstanceId::new(instance_id),
        fetch_contract: false,
        htl: 10,
        visited: VisitedPeers::empty(),
        subscribe: false,
    }));
    let get_bytes = bincode::serialize(&get_req)?;
    let get_msg = SymmetricMessage {
        packet_id: 1,
        confirm_receipt: vec![ack_msg.packet_id],
        payload: SymmetricMessagePayload::ShortMessage { payload: get_bytes },
    };
    let get_packet = bincode::serialize(&get_msg)?;
    send_symmetric(&sock, gateway, &outbound_key, &get_packet)?;
    println!(
        "sent GET request tx={} instance={} ({} bytes payload)",
        tx.id,
        hex::encode(instance_id),
        get_packet.len()
    );

    // --- listen for responses ---
    println!("\nwaiting for responses (10s)...");
    sock.set_read_timeout(Some(Duration::from_secs(10)))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut received_ids: Vec<u32> = Vec::new();
    while std::time::Instant::now() < deadline {
        let (plain, from_addr) = match recv_decrypted(&sock, &inbound_sym_key_bytes) {
            Ok(v) => v,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("timed out") || msg.contains("WouldBlock") || msg.contains("10060") {
                    println!("  (timeout waiting)");
                    continue;
                }
                println!("  recv error: {e}");
                continue;
            }
        };
        let msg: SymmetricMessage = match bincode::deserialize(&plain) {
            Ok(m) => m,
            Err(e) => {
                println!("  from {from_addr}: failed to decode SymmetricMessage: {e}");
                continue;
            }
        };
        received_ids.push(msg.packet_id);
        println!(
            "  <- from {from_addr} packet_id={} confirms={:?}",
            msg.packet_id, msg.confirm_receipt
        );
        handle_payload(&msg.payload);

        // Ack anything we receive so the gateway doesn't retransmit forever.
        let ack = SymmetricMessage {
            packet_id: 2 + received_ids.len() as u32,
            confirm_receipt: received_ids.clone().into_iter().rev().take(20).collect(),
            payload: SymmetricMessagePayload::NoOp,
        };
        let ack_bytes = bincode::serialize(&ack)?;
        let _ = send_symmetric(&sock, gateway, &outbound_key, &ack_bytes);
    }

    println!("\ndone.");
    Ok(())
}

fn handle_payload(payload: &SymmetricMessagePayload) {
    match payload {
        SymmetricMessagePayload::ShortMessage { payload } => {
            match bincode::deserialize::<NetMessage>(payload) {
                Ok(NetMessage::V1(NetMessageV1::Get(get))) => handle_get(get),
                Ok(other) => println!("     net message (non-get): {:?}", summarize_net(&other)),
                Err(e) => {
                    println!(
                        "     short message ({} bytes), not a NetMessage/Get we can decode: {e}",
                        payload.len()
                    );
                    println!("     hex: {}", hex::encode(&payload[..payload.len().min(120)]));
                }
            }
        }
        SymmetricMessagePayload::Ping { sequence } => println!("     ping seq={sequence}"),
        SymmetricMessagePayload::Pong { sequence } => println!("     pong seq={sequence}"),
        SymmetricMessagePayload::NoOp => println!("     noop"),
        SymmetricMessagePayload::AckConnection { .. } => println!("     ack-connection"),
        SymmetricMessagePayload::AckConnectionV2 { .. } => println!("     ack-connection-v2"),
        SymmetricMessagePayload::StreamFragment {
            stream_id,
            total_length_bytes,
            fragment_number,
            payload,
            ..
        } => println!(
            "     stream fragment stream={:?} frag={} total={} bytes={}",
            stream_id, fragment_number, total_length_bytes, payload.len()
        ),
        SymmetricMessagePayload::Upgrade(u) => println!("     upgrade: {u:?}"),
    }
}

fn handle_get(get: GetMsg) {
    match get {
        GetMsg::Response { id, instance_id, result, hop_count } => {
            println!("     GET RESPONSE tx={:?} instance={} hops={hop_count}", id, instance_id);
            match result {
                GetMsgResult::Found { key, value } => {
                    let state_len = value.state.as_ref().map(|s| s.size()).unwrap_or(0);
                    let has_contract = value.contract.is_some();
                    println!("       FOUND key={key} state_bytes={state_len} has_contract={has_contract}");
                }
                GetMsgResult::NotFound => println!("       NOT FOUND"),
            }
        }
        GetMsg::ForwardingAck { id, instance_id } => {
            println!("     forwarding ack tx={:?} instance={}", id, instance_id);
        }
        GetMsg::ResponseStreaming { id, instance_id, stream_id, key, total_size, includes_contract } => {
            println!("     GET RESPONSE STREAMING tx={:?} instance={} stream={:?} key={key} total={total_size} includes_contract={includes_contract}", id, instance_id, stream_id);
        }
        other => println!("     get msg: {other:?}"),
    }
}

fn summarize_net(msg: &NetMessage) -> &'static str {
    match msg {
        NetMessage::V1(NetMessageV1::Connect(_)) => "Connect",
        NetMessage::V1(NetMessageV1::Put(_)) => "Put",
        NetMessage::V1(NetMessageV1::Get(_)) => "Get",
        NetMessage::V1(NetMessageV1::Subscribe(_)) => "Subscribe",
        NetMessage::V1(NetMessageV1::Update(_)) => "Update",
        NetMessage::V1(NetMessageV1::Aborted(_)) => "Aborted",
        NetMessage::V1(NetMessageV1::NeighborHosting(_)) => "NeighborHosting",
        NetMessage::V1(NetMessageV1::InterestSync(_)) => "InterestSync",
        NetMessage::V1(NetMessageV1::ReadyState { .. }) => "ReadyState",
        NetMessage::V1(NetMessageV1::SubscribeHint(_)) => "SubscribeHint",
    }
}

fn recv_decrypted(
    sock: &UdpSocket,
    inbound_key_bytes: &[u8; 16],
) -> Result<(Vec<u8>, std::net::SocketAddr), Box<dyn std::error::Error>> {
    let mut buf = [0u8; MAX_PACKET];
    let (n, from) = sock.recv_from(&mut buf)?;
    if n == 0 || buf[0] != PACKET_TYPE_SYMMETRIC {
        return Err(format!("unexpected packet type {} len={n}", buf[0]).into());
    }
    let nonce = AesNonce::from_slice(&buf[1..1 + NONCE_SIZE]);
    let ciphertext_and_tag = &buf[1 + NONCE_SIZE..n];
    let cipher = Aes128Gcm::new_from_slice(inbound_key_bytes).map_err(|e| format!("{e}"))?;
    let plain = cipher
        .decrypt(nonce, ciphertext_and_tag)
        .map_err(|e| format!("aes-gcm decrypt: {e}"))?;
    Ok((plain, from))
}

fn send_symmetric(
    sock: &UdpSocket,
    to: std::net::SocketAddr,
    outbound_key: &Aes128Gcm,
    plaintext: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    // nonce: 4 random bytes + 8-byte counter-ish random (simple; good enough for a probe)
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    getrandom(&mut nonce_bytes);
    let nonce = AesNonce::from_slice(&nonce_bytes);
    let ct = outbound_key
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("encrypt: {e}"))?;
    let mut packet = Vec::with_capacity(1 + NONCE_SIZE + ct.len());
    packet.push(PACKET_TYPE_SYMMETRIC);
    packet.extend_from_slice(&nonce_bytes);
    packet.extend_from_slice(&ct);
    sock.send_to(&packet, to)?;
    Ok(())
}

fn getrandom(buf: &mut [u8]) {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
    f.read_exact(buf).expect("read urandom");
}
