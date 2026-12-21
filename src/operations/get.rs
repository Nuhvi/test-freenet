//! GET operation wire types and response handling.

use freenet_stdlib::prelude::{
    CodeHash, ContractContainer, ContractInstanceId, ContractKey, Parameters, WrappedState,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;

use crate::message::{NetMessage, NetMessageV1, Transaction};
use crate::operations::visited_peers::VisitedPeers;
use crate::query::QueryResult;
use crate::transport::symmetric_message::StreamId;
use crate::vlog;

// ---------- contract/store response shape ----------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreResponse {
    pub state: Option<WrappedState>,
    pub contract: Option<ContractContainer>,
}

// ---------- get operation (operations/get.rs) ----------

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum GetMsgResult {
    Found {
        key: ContractKey,
        value: StoreResponse,
    },
    NotFound,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetStreamingPayload {
    pub key: ContractKey,
    pub value: StoreResponse,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetCodeHashStreamingPayload {
    pub key: ContractKey,
    pub state: WrappedState,
    #[serde(deserialize_with = "Parameters::deser_params")]
    pub params: Parameters<'static>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum GetMsg {
    Request {
        id: Transaction,
        instance_id: ContractInstanceId,
        fetch_contract: bool,
        htl: usize,
        visited: VisitedPeers,
        #[serde(default)]
        subscribe: bool,
    },
    Response {
        id: Transaction,
        instance_id: ContractInstanceId,
        result: GetMsgResult,
        #[serde(default)]
        hop_count: usize,
    },
    ResponseStreaming {
        id: Transaction,
        instance_id: ContractInstanceId,
        stream_id: StreamId,
        key: ContractKey,
        total_size: u64,
        includes_contract: bool,
    },
    ResponseStreamingAck {
        id: Transaction,
        stream_id: StreamId,
    },
    ForwardingAck {
        id: Transaction,
        instance_id: ContractInstanceId,
    },
    ResponseCodeHash {
        id: Transaction,
        instance_id: ContractInstanceId,
        key: ContractKey,
        state: WrappedState,
        #[serde(deserialize_with = "Parameters::deser_params")]
        params: Parameters<'static>,
        hop_count: usize,
    },
    ResponseCodeHashStreaming {
        id: Transaction,
        instance_id: ContractInstanceId,
        stream_id: StreamId,
        key: ContractKey,
        total_size: u64,
        hop_count: usize,
    },
    FetchCode {
        id: Transaction,
        code_hash: CodeHash,
    },
    CodeResponse {
        id: Transaction,
        code_hash: CodeHash,
        code: Option<Vec<u8>>,
    },
    CodeResponseStreaming {
        id: Transaction,
        code_hash: CodeHash,
        stream_id: StreamId,
        total_size: u64,
    },
}

// ---------- request construction ----------

pub(crate) fn build_request(tx: Transaction, instance_id: [u8; 32], htl: usize) -> NetMessage {
    NetMessage::V1(NetMessageV1::Get(GetMsg::Request {
        id: tx,
        instance_id: ContractInstanceId::new(instance_id),
        fetch_contract: false,
        htl,
        visited: VisitedPeers::empty(),
        subscribe: false,
    }))
}

// ---------- response handling ----------

pub(crate) fn handle_get(
    get: GetMsg,
    stream_txs: &mut std::collections::BTreeMap<u32, Transaction>,
    _outgoing_acks: &mut Vec<(Transaction, StreamId)>,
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

/// Decode a fully assembled streaming response. The bytes may be a zstd frame
/// wrapping a full Get message, a known streaming payload shape, or opaque
/// state emitted as-is.
pub(crate) fn handle_streamed_response(
    buf: &[u8],
    candidate: &[u8],
    stream_txs: &mut BTreeMap<u32, Transaction>,
    outgoing_acks: &mut Vec<(Transaction, StreamId)>,
    from_addr: SocketAddr,
    query: &mut QueryResult,
) -> bool {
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
    if let Ok(p) = bincode::deserialize::<GetCodeHashStreamingPayload>(candidate) {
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
        crate::query::hex_preview(buf, 16)
    );
    query.found = true;
    query.state = Some(candidate.to_vec());
    true
}
