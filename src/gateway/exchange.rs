//! Per-gateway UDP session: symmetric framing, request sending, and response dispatch.

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};

use aes_gcm::Aes128Gcm;

use crate::message::{NetMessage, NetMessageV1, Transaction};
use crate::operations::connect::wire::ConnectMsg;
use crate::operations::get::GetMsg;
use crate::query::{QueryResult, StreamState, handle_payload};
use crate::transport::symmetric_message::{StreamId, SymmetricMessage, SymmetricMessagePayload};
use crate::transport::{decrypt_symmetric_packet, send_symmetric, symmetric_key};
use crate::vlog;

pub(crate) struct GatewayExchange<'a> {
    sock: &'a UdpSocket,
    pub(crate) gateway: std::net::SocketAddr,
    outbound_key: &'a Aes128Gcm,
    inbound_cipher: Aes128Gcm,
    pub(crate) received_ids: Vec<u32>,
    next_packet_id: u32,
    streams: BTreeMap<u32, StreamState>,
    stream_txs: BTreeMap<u32, Transaction>,
    outgoing_acks: Vec<(Transaction, StreamId)>,
}

impl<'a> GatewayExchange<'a> {
    pub(crate) fn new(
        sock: &'a UdpSocket,
        gateway: SocketAddr,
        outbound_key: &'a Aes128Gcm,
        inbound_key_bytes: &[u8; 16],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            sock,
            gateway,
            outbound_key,
            inbound_cipher: symmetric_key(inbound_key_bytes)?,
            received_ids: Vec::new(),
            next_packet_id: 1,
            streams: BTreeMap::new(),
            stream_txs: BTreeMap::new(),
            outgoing_acks: Vec::new(),
        })
    }

    pub(crate) fn recent_receipts(&self) -> Vec<u32> {
        self.received_ids.iter().copied().rev().take(20).collect()
    }

    pub(crate) fn send_payload_with_receipts(
        &mut self,
        payload: SymmetricMessagePayload,
        receipts: Vec<u32>,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let sym = SymmetricMessage {
            packet_id: self.next_packet_id,
            confirm_receipt: receipts,
            payload,
        };
        self.next_packet_id += 1;
        let bytes = bincode::serialize(&sym)?;
        send_symmetric(self.sock, self.gateway, self.outbound_key, &bytes)?;
        Ok(bytes.len())
    }

    fn send_payload(
        &mut self,
        payload: SymmetricMessagePayload,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let receipts = self.recent_receipts();
        self.send_payload_with_receipts(payload, receipts)?;
        Ok(())
    }

    pub(crate) fn send_connect_msg(
        &mut self,
        msg: ConnectMsg,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let bytes = bincode::serialize(&NetMessage::V1(NetMessageV1::Connect(msg)))?;
        self.send_payload(SymmetricMessagePayload::ShortMessage { payload: bytes })
    }

    /// Decrypt and process one packet from the gateway. Returns whether the
    /// message was terminal for the current transaction.
    pub(crate) fn handle_packet(
        &mut self,
        packet: &[u8],
        from_addr: std::net::SocketAddr,
        tx: &Transaction,
        result: &mut QueryResult,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let plain = decrypt_symmetric_packet(packet, &self.inbound_cipher)?;
        let msg: SymmetricMessage = bincode::deserialize(&plain)?;
        if let SymmetricMessagePayload::Ping { sequence } = &msg.payload {
            self.received_ids.push(msg.packet_id);
            let sequence = *sequence;
            self.send_payload(SymmetricMessagePayload::Pong { sequence })?;
            vlog!("< gateway ping seq={sequence} > pong");
            return Ok(false);
        }
        self.received_ids.push(msg.packet_id);
        let terminal = handle_payload(
            &msg.payload,
            &mut self.streams,
            &mut self.stream_txs,
            &mut self.outgoing_acks,
            tx,
            from_addr,
            result,
        );
        for (id, stream_id) in std::mem::take(&mut self.outgoing_acks) {
            let ack = NetMessage::V1(NetMessageV1::Get(GetMsg::ResponseStreamingAck {
                id,
                stream_id,
            }));
            let bytes = bincode::serialize(&ack)?;
            self.send_payload(SymmetricMessagePayload::ShortMessage { payload: bytes })?;
            vlog!("> response_streaming_ack stream={}", stream_id.0);
        }
        // Ack anything we receive so the gateway doesn't retransmit forever.
        self.send_payload(SymmetricMessagePayload::NoOp)?;
        Ok(terminal)
    }
}
