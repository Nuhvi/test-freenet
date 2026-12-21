//! Wire types for the UDP symmetric-message transport (mirrors freenet-core
//! `transport/symmetric_message.rs`; only the serde/bincode layout matters).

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
