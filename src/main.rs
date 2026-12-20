mod wire;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use std::net::UdpSocket;
use std::time::Duration;
use wire::{
    GetMsg, GetMsgResult, GetStreamingPayload, NetMessage, NetMessageV1, OutboundConnection,
    OutboundConnectionV2, SymmetricMessage, SymmetricMessagePayload, Transaction, TransactionType,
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

macro_rules! vlog {
    ($($t:tt)*) => {
        if crate::verbose() { eprintln!($($t)*); }
    };
}

// Gateway: gw1.freenet.org
const GATEWAY_ADDR: &str = "5.9.111.215:31337";
const GATEWAY_PUBKEY_HEX: &str = "25836988b1d2449f7971a3c553dc896619a170d9c6ad46e75c2443778d70585a";

// Protocol version 0.2.178, min compatible 0.2.157, format 1
const PROTOC_VERSION: [u8; 8] = [0xFF, 0, 2, 0, 178, 0, 157, 1];

const PACKET_TYPE_INTRO: u8 = 0x01;
const PACKET_TYPE_SYMMETRIC: u8 = 0x02;
const NONCE_SIZE: usize = 12;
const MAX_PACKET: usize = 1200;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut verbose = false;
    let mut raw = false;
    let mut max_bytes: usize = 1024;
    let mut contract: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-v" | "--verbose" => verbose = true,
            "--raw" => raw = true,
            "--max-bytes" => {
                let v = args.next().ok_or("--max-bytes requires a value")?;
                max_bytes = v.parse().map_err(|_| format!("invalid --max-bytes: {v}"))?;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: test-freenet [--verbose] [--raw] [--max-bytes N] [<contract-id-base58>]"
                );
                println!();
                println!(
                    "Fetches a contract's state from a Freenet gateway over UDP (no websocket)."
                );
                println!();
                println!("Options:");
                println!("  -v, --verbose      Show handshake/request/response details on stderr");
                println!("      --raw          Write full raw state bytes to stdout");
                println!(
                    "      --max-bytes N  Max bytes to output (default: 1024, ignored with --raw)"
                );
                return Ok(());
            }
            s if s.starts_with('-') => return Err(format!("unknown option: {s}").into()),
            s => {
                if contract.is_some() {
                    return Err("only one contract id argument expected".into());
                }
                contract = Some(s.to_string());
            }
        }
    }
    VERBOSE.store(verbose, std::sync::atomic::Ordering::Relaxed);
    RAW.store(raw, std::sync::atomic::Ordering::Relaxed);
    MAX_BYTES.store(max_bytes, std::sync::atomic::Ordering::Relaxed);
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

    vlog!("* connect gateway={gateway}");
    vlog!("* gateway_pubkey={GATEWAY_PUBKEY_HEX}");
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
        vlog!("<   gateway_protoc_version={}", hex::encode(v));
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
    vlog!("> handshake_ack sent bytes={}", ack_bytes.len());

    // --- send a GET request ---
    let tx = Transaction::new_random(TransactionType::Get);
    let instance_id: [u8; 32] = if let Some(ref s) = contract {
        let bytes = bs58_decode(s)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("contract id must decode to 32 bytes, got {}", bytes.len()))?;
        vlog!("* querying contract: {s}");
        arr
    } else {
        let mut b = [0u8; 32];
        getrandom(&mut b);
        vlog!("* querying random contract (pass a base58 contract id arg to query a real one)");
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
    vlog!("> GET tx={}", tx.id);
    vlog!(">   instance={}", hex::encode(instance_id));
    vlog!(
        ">   fetch_contract=false htl=10 subscribe=false packet_bytes={}",
        get_packet.len()
    );

    // --- listen for responses ---
    vlog!("* waiting for response (15s)");
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut received_ids: Vec<u32> = Vec::new();
    let mut streams: std::collections::BTreeMap<u32, StreamState> =
        std::collections::BTreeMap::new();
    let mut stream_txs: std::collections::BTreeMap<u32, Transaction> =
        std::collections::BTreeMap::new();
    let mut outgoing_acks: Vec<(Transaction, wire::StreamId)> = Vec::new();
    let mut got_terminal = false;
    while std::time::Instant::now() < deadline {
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
            let _ = send_symmetric(
                &sock,
                gateway,
                &outbound_key,
                &bincode::serialize(&sym)?,
            );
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
            got_terminal = true;
            break;
        }
    }

    if !got_terminal {
        eprintln!("error: timed out waiting for response");
        std::process::exit(2);
    }
    Ok(())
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

fn maybe_decompress(
    wire: &[u8],
) -> Result<std::borrow::Cow<'_, [u8]>, Box<dyn std::error::Error>> {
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
) -> bool {
    match payload {
        SymmetricMessagePayload::ShortMessage { payload } => {
            let decompressed = match maybe_decompress(payload) {
                Ok(v) => v,
                Err(e) => {
                    vlog!("< unknown compressed short message: {e} ({} bytes)", payload.len());
                    vlog!("<   payload prefix: {}", hex_preview(payload, 32));
                    return false;
                }
            };
            let payload: &[u8] = &decompressed;
            if payload.len() >= 8 {
                let outer = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                let inner = u32::from_le_bytes(payload[4..8].try_into().unwrap());
                if outer == 0 && inner == 2 {
                    match bincode::deserialize::<NetMessage>(payload) {
                        Ok(NetMessage::V1(NetMessageV1::Get(get))) => {
                            return handle_get(get, stream_txs, outgoing_acks, from_addr)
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
                            eprintln!("error: request aborted by network tx={}", tx.id);
                            std::process::exit(1);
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
                vlog!("< message {name} from={from_addr} ({} bytes)", payload.len());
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
                    return handle_get(get, stream_txs, outgoing_acks, from_addr);
                }
                // Best-effort decode of known streamed payload shapes; anything
                // unfamiliar is emitted as raw bytes (UTF-8 text or hexdump).
                if let Ok(p) = bincode::deserialize::<GetStreamingPayload>(candidate) {
                    let state_len = p.value.state.as_ref().map(|s| s.size()).unwrap_or(0);
                    let has_contract = p.value.contract.is_some();
                    vlog!("< response Get Found (streamed) key={}", p.key);
                    vlog!("< state_bytes={state_len} has_contract={has_contract}");
                    if let Some(state) = &p.value.state {
                        emit_state(state.as_ref());
                    }
                    return true;
                }
                if let Ok(p) =
                    bincode::deserialize::<wire::GetCodeHashStreamingPayload>(candidate)
                {
                    vlog!("< response Get CodeHash (streamed) key={}", p.key);
                    vlog!("< state_bytes={}", p.state.size());
                    emit_state(p.state.as_ref());
                    return true;
                }
                vlog!(
                    "< streamed response (unknown shape, {} bytes) key_prefix={}",
                    buf.len(),
                    hex_preview(&buf, 16)
                );
                emit_state(candidate);
                return true;
            }
            false
        }
    }
}

fn handle_get(
    get: GetMsg,
    stream_txs: &mut std::collections::BTreeMap<u32, Transaction>,
    _outgoing_acks: &mut Vec<(Transaction, wire::StreamId)>,
    from_addr: std::net::SocketAddr,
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
                if let Some(state) = &value.state {
                    emit_state(state.as_ref());
                }
                true
            }
            GetMsgResult::NotFound => {
                vlog!(
                    "< response Get NotFound tx={} hops={hop_count} from={from_addr}",
                    id.id
                );
                eprintln!("not found: {instance_id}");
                std::process::exit(1);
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
            vlog!(
                "<   instance={instance_id} state_bytes={}",
                state.size()
            );
            emit_state(state.as_ref());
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
            vlog!("< response Get ResponseStreaming tx={} from={from_addr}", id.id);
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
            vlog!(
                "<   stream_id={} total_bytes={total_size}",
                stream_id.0
            );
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
        eprintln!(
            "< state_preview: {preview}{}",
            if bytes.len() > 120 { "..." } else { "" }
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
                "... ({} bytes total, truncated to {max}; use --raw or --max-bytes N)",
                bytes.len()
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
                "... ({} bytes total; use --raw to dump full bytes, or --max-bytes N for a larger preview)",
                bytes.len()
            );
        }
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
