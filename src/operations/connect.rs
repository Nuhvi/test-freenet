//! CONNECT operation message handling.

use std::net::SocketAddr;

use crate::message::{NetMessage, NetMessageV1, Transaction};
use crate::operations::connect::wire::{
    ConnectMsg, ConnectRequest, Location, PeerAddr, PeerKeyLocation, TransportPublicKey,
};
use crate::operations::visited_peers::VisitedPeers;
use crate::query::QueryResult;
use crate::term;
use crate::{clog, vlog};

pub mod wire;

pub(crate) fn build_request(
    tx: Transaction,
    desired_location: f64,
    joiner_pubkey: [u8; 32],
    htl: usize,
) -> NetMessage {
    let request = ConnectRequest {
        desired_location: Location(desired_location),
        joiner: PeerKeyLocation {
            pub_key: TransportPublicKey(joiner_pubkey.to_vec()),
            peer_addr: PeerAddr::Unknown,
        },
        ttl: htl.min(u8::MAX as usize) as u8,
        visited: VisitedPeers::empty(),
        uphill_budget: 8,
    };
    NetMessage::V1(NetMessageV1::Connect(ConnectMsg::Request {
        id: tx,
        payload: request,
    }))
}

pub(crate) fn fmt_peer(p: &PeerKeyLocation) -> String {
    let addr = match &p.peer_addr {
        PeerAddr::Unknown => "<unknown>".to_string(),
        PeerAddr::Known(a) => a.to_string(),
    };
    format!("pubkey={} addr={addr}", hex::encode(&p.pub_key.0))
}

pub(crate) fn connect_msg_tx(msg: &ConnectMsg) -> Transaction {
    match msg {
        ConnectMsg::Request { id, .. }
        | ConnectMsg::RequestNative { id, .. }
        | ConnectMsg::Response { id, .. }
        | ConnectMsg::ResponseNative { id, .. }
        | ConnectMsg::ObservedAddress { id, .. }
        | ConnectMsg::Rejected { id, .. }
        | ConnectMsg::ConnectFailed { id, .. } => *id,
    }
}

pub(crate) fn handle_connect(
    msg: ConnectMsg,
    from_addr: SocketAddr,
    query: &mut QueryResult,
) -> bool {
    match msg {
        ConnectMsg::ObservedAddress { id, address } => {
            clog!(
                "< connect {} tx={} from={from_addr} address={address}",
                term::cyan("ObservedAddress"),
                id.id
            );
            false
        }
        ConnectMsg::Response { id, payload } | ConnectMsg::ResponseNative { id, payload, .. } => {
            let acceptor = fmt_peer(&payload.acceptor);
            clog!(
                "< connect {} tx={} from={from_addr} acceptor=({acceptor})",
                term::green("Response"),
                id.id
            );
            query.connect_status = Some("response");
            query.acceptors.push(payload.acceptor);
            true
        }
        ConnectMsg::Rejected {
            id,
            desired_location,
        } => {
            clog!(
                "< connect {} tx={} from={from_addr} desired_location={}",
                term::yellow("Rejected"),
                id.id,
                desired_location.0
            );
            if query.acceptors.is_empty() && query.connect_status != Some("response") {
                query.connect_status = Some("rejected");
                true
            } else {
                false
            }
        }
        ConnectMsg::ConnectFailed {
            id,
            failed_acceptor_addr,
        } => {
            clog!(
                "< connect {} tx={} from={from_addr} failed_acceptor_addr={failed_acceptor_addr}",
                term::red("ConnectFailed"),
                id.id
            );
            if query.acceptors.is_empty() && query.connect_status != Some("response") {
                query.connect_status = Some("connect-failed");
                true
            } else {
                false
            }
        }
        ConnectMsg::Request { id, payload } | ConnectMsg::RequestNative { id, payload, .. } => {
            vlog!(
                "< connect Request tx={} from={from_addr} desired={}",
                id.id,
                payload.desired_location.0
            );
            false
        }
    }
}
