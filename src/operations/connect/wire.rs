//! Connect protocol wire types (mirrors freenet-core `operations/connect/wire.rs`).
//! Variant and field order are bincode-significant; do not reorder.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

use crate::message::Transaction;
use crate::operations::visited_peers::VisitedPeers;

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

/// Appended fields of the QUIC-native CONNECT variants (freenet-core 0.2.17x).
/// We still only use UDP, but must decode the variants so newer peers can send
/// them instead of hitting a wire decode error.
#[derive(Debug, Serialize, Deserialize)]
pub struct NativeOffer {
    pub level: u8,
    pub percent: u8,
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
    RequestNative {
        id: Transaction,
        payload: ConnectRequest,
        offer: NativeOffer,
    },
    ResponseNative {
        id: Transaction,
        payload: ConnectResponse,
        decision: u8,
    },
}
