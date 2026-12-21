//! Probe result state and top-level gateway payload dispatch.

use crate::dial;
use crate::message::{NetMessage, NetMessageV1, Transaction};
use crate::operations::connect::wire::PeerKeyLocation;
use crate::operations::connect::{connect_msg_tx, handle_connect};
use crate::operations::get::{self, handle_get};
use crate::transport::symmetric_message::{StreamId, SymmetricMessagePayload};
use crate::vlog;

#[derive(Default)]
pub struct QueryResult {
    pub found: bool,
    pub not_found: bool,
    pub aborted: bool,
    pub state: Option<Vec<u8>>,
    pub hops: Option<usize>,
    pub key: Option<String>,
    pub endpoint: Option<String>,
    pub connect_status: Option<&'static str>,
    pub acceptors: Vec<PeerKeyLocation>,
    pub dial: Option<Result<dial::DialInfo, String>>,
}

#[derive(Default)]
pub(crate) struct StreamState {
    total: u64,
    frags: std::collections::BTreeMap<u32, Vec<u8>>,
    assembled: bool,
    last_reported: u64,
}

const WIRE_ZSTD_PREFIX: [u8; 4] = [1, 0, 0, 0];
const WIRE_ZSTD_MAX_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn maybe_decompress(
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

pub(crate) fn hex_preview(bytes: &[u8], n: usize) -> String {
    bytes
        .iter()
        .take(n)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn handle_payload(
    payload: &SymmetricMessagePayload,
    streams: &mut std::collections::BTreeMap<u32, StreamState>,
    stream_txs: &mut std::collections::BTreeMap<u32, Transaction>,
    outgoing_acks: &mut Vec<(Transaction, StreamId)>,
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
                return get::handle_streamed_response(
                    &buf,
                    candidate,
                    stream_txs,
                    outgoing_acks,
                    from_addr,
                    query,
                );
            }
            false
        }
    }
}
