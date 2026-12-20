//! Shared transport-level framing/crypto for talking to Freenet peers over UDP.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use x25519_dalek::{PublicKey, StaticSecret};

pub type BoxError = Box<dyn std::error::Error>;

// Protocol version 0.2.178, min compatible 0.2.157, format 1
pub const PROTOC_VERSION: [u8; 8] = [0xFF, 0, 2, 0, 178, 0, 157, 1];

pub const PACKET_TYPE_INTRO: u8 = 0x01;
pub const PACKET_TYPE_SYMMETRIC: u8 = 0x02;
pub const NONCE_SIZE: usize = 12;
pub const MAX_PACKET: usize = 1200;

const NEW_FORMAT_MARKER: u8 = 0xFF;
const FORMAT_CROSS_SERIES: u8 = 2;
const CROSS_FLAG: u16 = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionInfo {
    pub version: (u8, u8, u16),
    pub min_compatible: Option<(u8, u8, u16)>,
}

impl fmt::Display for VersionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (major, minor, patch) = self.version;
        write!(f, "{major}.{minor}.{patch}")
    }
}

/// Parse the 8-byte protocol version field used in transport intros and
/// `AckConnectionV2` (mirrors freenet-core `version_cmp::parse_version_bytes`).
pub fn parse_version(bytes: &[u8; 8]) -> VersionInfo {
    if bytes[0] == NEW_FORMAT_MARKER && bytes[7] != 0 {
        let major = bytes[1];
        let minor = bytes[2];
        let patch = u16::from_be_bytes([bytes[3], bytes[4]]);
        let min_patch = u16::from_be_bytes([bytes[5], bytes[6]]);
        if bytes[7] == FORMAT_CROSS_SERIES && min_patch & CROSS_FLAG != 0 {
            let major_back = ((min_patch >> 14) & 1) as u8;
            let floor = (
                major.saturating_sub(major_back),
                ((min_patch >> 8) & 0x3F) as u8,
                min_patch & 0xFF,
            );
            return VersionInfo {
                version: (major, minor, patch),
                min_compatible: Some(floor),
            };
        }
        VersionInfo {
            version: (major, minor, patch),
            min_compatible: Some((major, minor, min_patch)),
        }
    } else {
        // Legacy format: [major, minor, patch_u8, flags(4), reserved=0]
        VersionInfo {
            version: (bytes[0], bytes[1], bytes[2] as u16),
            min_compatible: None,
        }
    }
}

pub fn version_summary(bytes: &[u8; 8]) -> String {
    let info = parse_version(bytes);
    match info.min_compatible {
        Some((major, minor, patch)) => {
            format!("{} (min {major}.{minor}.{patch})", info)
        }
        None => info.to_string(),
    }
}

/// Bidirectional compatibility check against our advertised version/floor.
pub fn check_compatible(remote_bytes: &[u8; 8]) -> Result<VersionInfo, String> {
    let local = parse_version(&PROTOC_VERSION);
    let remote = parse_version(remote_bytes);

    if let Some(local_min) = local.min_compatible {
        if remote.version < local_min {
            return Err(format!(
                "remote {} too old for our min_compatible {}.{}.{}",
                remote, local_min.0, local_min.1, local_min.2
            ));
        }
    }
    if let Some(remote_min) = remote.min_compatible {
        if local.version < remote_min {
            return Err(format!(
                "our {} too old for remote's min_compatible {}.{}.{}",
                local, remote_min.0, remote_min.1, remote_min.2
            ));
        }
    }
    Ok(remote)
}

pub fn getrandom(buf: &mut [u8]) {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
    f.read_exact(buf).expect("read urandom");
}

pub fn symmetric_key(bytes: &[u8; 16]) -> Result<Aes128Gcm, BoxError> {
    Aes128Gcm::new_from_slice(bytes).map_err(|e| format!("invalid symmetric key: {e}").into())
}

/// Build an outbound intro packet:
/// `0x01 || ephemeral_x25519_pubkey(32) || ChaCha20Poly1305(version || inbound_key)`.
pub fn build_intro(remote_pub: &PublicKey, inbound_key: &[u8; 16]) -> Result<Vec<u8>, BoxError> {
    let mut plaintext = [0u8; 24];
    plaintext[..8].copy_from_slice(&PROTOC_VERSION);
    plaintext[8..].copy_from_slice(inbound_key);

    let mut ephemeral_bytes = [0u8; 32];
    getrandom(&mut ephemeral_bytes);
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(remote_pub);
    if !shared.was_contributory() {
        return Err("DH was not contributory".into());
    }
    let cipher = ChaCha20Poly1305::new(shared.as_bytes().into());
    let ct = cipher
        .encrypt(&ChaNonce::default(), plaintext.as_ref())
        .map_err(|e| format!("encrypt intro: {e}"))?;

    let mut packet = Vec::with_capacity(1 + 32 + ct.len());
    packet.push(PACKET_TYPE_INTRO);
    packet.extend_from_slice(ephemeral_public.as_bytes());
    packet.extend_from_slice(&ct);
    Ok(packet)
}

/// Decrypt an incoming intro using our X25519 static secret.
/// Returns `(protocol_version_bytes, remote_inbound_symmetric_key)`.
pub fn decrypt_intro(
    our_secret: &StaticSecret,
    packet: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), BoxError> {
    if packet.len() < 1 + 32 + 16 || packet[0] != PACKET_TYPE_INTRO {
        return Err("not an intro packet".into());
    }
    let ephemeral_pub: [u8; 32] = packet[1..33].try_into().unwrap();
    let shared = our_secret.diffie_hellman(&PublicKey::from(ephemeral_pub));
    if !shared.was_contributory() {
        return Err("DH was not contributory".into());
    }
    let cipher = ChaCha20Poly1305::new(shared.as_bytes().into());
    let plain = cipher
        .decrypt(&ChaNonce::default(), &packet[33..])
        .map_err(|e| format!("decrypt intro: {e}"))?;
    if plain.len() < 24 {
        return Err("intro plaintext too short".into());
    }
    let key: [u8; 16] = plain[8..24].try_into().unwrap();
    Ok((plain[..8].to_vec(), key))
}

pub fn decrypt_symmetric_packet(packet: &[u8], key: &Aes128Gcm) -> Result<Vec<u8>, BoxError> {
    if packet.len() < 1 + NONCE_SIZE + 16 || packet[0] != PACKET_TYPE_SYMMETRIC {
        return Err(format!(
            "unexpected packet type {} len={}",
            packet.first().copied().unwrap_or(0),
            packet.len()
        )
        .into());
    }
    let nonce = AesNonce::from_slice(&packet[1..1 + NONCE_SIZE]);
    let ciphertext_and_tag = &packet[1 + NONCE_SIZE..];
    key.decrypt(nonce, ciphertext_and_tag)
        .map_err(|e| format!("aes-gcm decrypt: {e}").into())
}

pub fn recv_raw(sock: &UdpSocket) -> std::io::Result<(Vec<u8>, SocketAddr)> {
    let mut buf = [0u8; MAX_PACKET];
    let (n, from) = sock.recv_from(&mut buf)?;
    Ok((buf[..n].to_vec(), from))
}

pub fn recv_decrypted(
    sock: &UdpSocket,
    inbound_key_bytes: &[u8; 16],
) -> Result<(Vec<u8>, SocketAddr), BoxError> {
    let (packet, from) = recv_raw(sock)?;
    let key = symmetric_key(inbound_key_bytes)?;
    let plain = decrypt_symmetric_packet(&packet, &key)?;
    Ok((plain, from))
}

pub fn send_symmetric(
    sock: &UdpSocket,
    to: SocketAddr,
    outbound_key: &Aes128Gcm,
    plaintext: &[u8],
) -> Result<(), BoxError> {
    // nonce: 12 random bytes (probe-grade; unique enough for short-lived probes)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_new_and_old_versions() {
        let info = parse_version(&PROTOC_VERSION);
        assert_eq!(info.version, (0, 2, 178));
        assert_eq!(info.min_compatible, Some((0, 2, 157)));

        let old = [0xFF, 0, 2, 0, 146, 0, 122, 1];
        let info = parse_version(&old);
        assert_eq!(info.version, (0, 2, 146));
        assert_eq!(info.min_compatible, Some((0, 2, 122)));
        assert!(check_compatible(&old).is_err());

        let legacy = [0, 2, 100, 0, 0, 0, 0, 0];
        let info = parse_version(&legacy);
        assert_eq!(info.version, (0, 2, 100));
        assert_eq!(info.min_compatible, None);
        assert!(check_compatible(&legacy).is_err());
    }
}
