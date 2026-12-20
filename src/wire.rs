//! Minimal wire types vendored/adapted from freenet-core (commit 88075dc2).
//! Only the serde/bincode layout matters; methods/runtime behavior are omitted.
//! Keep enum variant order and field order EXACT (bincode is positional).

use freenet_stdlib::prelude::{
    CodeHash, ContractContainer, ContractInstanceId, ContractKey, Parameters, WrappedState,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::net::SocketAddr;

// ---------- transport (symmetric_message.rs) ----------

pub type PacketId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
#[serde(transparent)]
pub struct StreamId(pub u32);

#[derive(Debug, Serialize, Deserialize)]
pub struct SymmetricMessage {
    pub packet_id: PacketId,
    pub confirm_receipt: Vec<PacketId>,
    pub payload: SymmetricMessagePayload,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OutboundConnection {
    pub key: [u8; 16],
    pub remote_addr: SocketAddr,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OutboundConnectionV2 {
    pub key: [u8; 16],
    pub remote_addr: SocketAddr,
    pub protoc_version: [u8; 8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradeControl {
    Offer { attempt: u32, caps: u32 },
    Accept { attempt: u32 },
    Decline { attempt: u32, reason: u8 },
    Complete { attempt: u32 },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum SymmetricMessagePayload {
    AckConnection {
        result: Result<OutboundConnection, Cow<'static, str>>,
    },
    ShortMessage {
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    },
    StreamFragment {
        stream_id: StreamId,
        total_length_bytes: u64,
        fragment_number: u32,
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
        #[serde(with = "serde_bytes_option")]
        metadata_bytes: Option<Vec<u8>>,
    },
    NoOp,
    Ping {
        sequence: u64,
    },
    Pong {
        sequence: u64,
    },
    AckConnectionV2 {
        connection: OutboundConnectionV2,
    },
    Upgrade(UpgradeControl),
}

mod serde_bytes_option {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match v {
            Some(bytes) => s.serialize_some(serde_bytes::Bytes::new(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(d)?;
        Ok(opt.map(|b| b.into_vec()))
    }
}

// ---------- core message ids (message.rs) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Transaction {
    #[serde(with = "ulid_serde")]
    pub id: ulid::Ulid,
    #[serde(with = "option_ulid_serde")]
    pub parent: Option<ulid::Ulid>,
}

impl std::fmt::Display for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.id)
    }
}

mod ulid_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S>(v: &ulid::Ulid, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D>(d: D) -> Result<ulid::Ulid, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(d)?;
        ulid::Ulid::from_string(&s).map_err(serde::de::Error::custom)
    }
}
mod option_ulid_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S>(v: &Option<ulid::Ulid>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match v {
            Some(u) => s.serialize_some(&u.to_string()),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D>(d: D) -> Result<Option<ulid::Ulid>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(d)?;
        match opt {
            Some(s) => ulid::Ulid::from_string(&s)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransactionType {
    Connect = 0,
    Put = 1,
    Get = 2,
    Subscribe = 3,
    Update = 4,
}

impl Transaction {
    pub fn new_random(ty: TransactionType) -> Self {
        // ULID random + timestamp from system time; then force type byte in low 8 bits.
        let mut id = ulid::Ulid::new();
        let raw = id.0 & 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FF00u128;
        id = ulid::Ulid(raw | (ty as u8 as u128));
        Self { id, parent: None }
    }
}

// ---------- ring (visited_peers.rs, wire shape only) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisitedPeers {
    #[serde(with = "bytes64")]
    pub bits: [u8; 64],
}

mod bytes64 {
    use serde::de::{SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut t = s.serialize_tuple(64)?;
        for b in v {
            t.serialize_element(b)?;
        }
        t.end()
    }

    pub fn deserialize<'de, D>(d: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = [u8; 64];
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("64 bytes")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [0u8; 64];
                for (i, b) in out.iter_mut().enumerate() {
                    *b = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                Ok(out)
            }
        }
        d.deserialize_tuple(64, V)
    }
}

impl VisitedPeers {
    pub fn empty() -> Self {
        Self { bits: [0u8; 64] }
    }
}

// ---------- contract/store (handler.rs shape) ----------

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

// ---------- connect operation (operations/connect.rs, connect/wire.rs) ----------

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Location(pub f64);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportPublicKey(#[serde(with = "serde_bytes")] pub Vec<u8>);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PeerAddr {
    Unknown,
    Known(SocketAddr),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerKeyLocation {
    pub pub_key: TransportPublicKey,
    pub peer_addr: PeerAddr,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub desired_location: Location,
    pub joiner: PeerKeyLocation,
    pub ttl: u8,
    pub visited: VisitedPeers,
    pub uphill_budget: u8,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ConnectResponse {
    pub acceptor: PeerKeyLocation,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ConnectMsg {
    Request {
        id: Transaction,
        payload: ConnectRequest,
    },
    Response {
        id: Transaction,
        payload: ConnectResponse,
    },
    ObservedAddress {
        id: Transaction,
        address: SocketAddr,
    },
    Rejected {
        id: Transaction,
        desired_location: Location,
    },
    ConnectFailed {
        id: Transaction,
        failed_acceptor_addr: SocketAddr,
    },
}

// ---------- net message (message.rs) ----------
// Vendor variants are kept in wire order; unknown payload shapes are opaque
// so variant indices stay aligned while decoding real traffic.

#[derive(Debug, Serialize, Deserialize)]
pub struct OpaqueMessage(#[serde(with = "serde_bytes")] pub Vec<u8>);

#[derive(Debug, Serialize, Deserialize)]
pub enum NetMessage {
    V1(NetMessageV1),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum NetMessageV1 {
    Connect(ConnectMsg),            // 0
    Put(OpaqueMessage),             // 1
    Get(GetMsg),                    // 2
    Subscribe(OpaqueMessage),       // 3
    Update(OpaqueMessage),          // 4
    Aborted(Transaction),           // 5
    NeighborHosting(OpaqueMessage), // 6
    InterestSync(OpaqueMessage),    // 7
    ReadyState { ready: bool },     // 8
    SubscribeHint(OpaqueMessage),   // 9
}
