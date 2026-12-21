//! Core message ids and top-level net messages (mirrors freenet-core `message.rs`).

use serde::{Deserialize, Serialize};

use crate::operations::connect::wire::ConnectMsg;
use crate::operations::get::GetMsg;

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

// ---------- net message ----------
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
