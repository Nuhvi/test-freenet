//! Shared transport-level framing and re-exports for talking to Freenet peers over UDP.

use std::net::{SocketAddr, UdpSocket};

pub mod connection_handler;
pub mod crypto;
pub mod symmetric_message;

pub use connection_handler::version_cmp::{PROTOC_VERSION, check_compatible, version_summary};
pub use crypto::{
    build_intro, decrypt_intro, decrypt_symmetric_packet, getrandom, recv_decrypted,
    send_symmetric, symmetric_key,
};

pub type BoxError = Box<dyn std::error::Error>;

pub const PACKET_TYPE_INTRO: u8 = 0x01;
pub const PACKET_TYPE_SYMMETRIC: u8 = 0x02;
pub const NONCE_SIZE: usize = 12;
pub const MAX_PACKET: usize = 1200;

pub fn recv_raw(sock: &UdpSocket) -> std::io::Result<(Vec<u8>, SocketAddr)> {
    let mut buf = [0u8; MAX_PACKET];
    let (n, from) = sock.recv_from(&mut buf)?;
    Ok((buf[..n].to_vec(), from))
}
