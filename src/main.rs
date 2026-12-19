use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as ChaKeyInit, Nonce as ChaNonce};
use std::net::UdpSocket;
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

// Gateway: gw1.freenet.org
const GATEWAY_ADDR: &str = "5.9.111.215:31337";
const GATEWAY_PUBKEY_HEX: &str = "25836988b1d2449f7971a3c553dc896619a170d9c6ad46e75c2443778d70585a";

// Protocol version 0.2.178, min compatible 0.2.157, format 1
// Layout: [0xFF, major, minor, patch_hi, patch_lo, min_patch_hi, min_patch_lo, 1]
const PROTOC_VERSION: [u8; 8] = [0xFF, 0, 2, 0, 178, 0, 157, 1];

const PACKET_TYPE_INTRO: u8 = 0x01;
const PACKET_TYPE_SYMMETRIC: u8 = 0x02;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const MAX_PACKET: usize = 1200;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let gateway: std::net::SocketAddr = GATEWAY_ADDR.parse()?;
    let gateway_pub_bytes = hex::decode(GATEWAY_PUBKEY_HEX)?;
    let gateway_pub = PublicKey::from(<[u8; 32]>::try_from(gateway_pub_bytes.as_slice())?);

    // Our ephemeral X25519 identity for this probe
    let mut our_secret_bytes = [0u8; 32];
    getrandom(&mut our_secret_bytes);
    let our_secret = StaticSecret::from(our_secret_bytes);
    let _our_pub = PublicKey::from(&our_secret);

    // The symmetric key the gateway will use to SEND to us (we decrypt with this).
    // This is what goes in the intro plaintext.
    let mut inbound_sym_key_bytes = [0u8; 16];
    getrandom(&mut inbound_sym_key_bytes);

    // Build intro plaintext: version(8) || inbound_symmetric_key(16)
    let mut plaintext = [0u8; 24];
    plaintext[..8].copy_from_slice(&PROTOC_VERSION);
    plaintext[8..].copy_from_slice(&inbound_sym_key_bytes);

    // Encrypt intro: X25519 static-ephemeral to gateway's pubkey, ChaCha20Poly1305, zero nonce.
    let mut ephemeral_bytes = [0u8; 32];
    getrandom(&mut ephemeral_bytes);
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(&gateway_pub);
    if !shared.was_contributory() {
        return Err("DH was not contributory".into());
    }
    let cipher = ChaCha20Poly1305::new(shared.as_bytes().into());
    let ct = cipher
        .encrypt(&ChaNonce::default(), plaintext.as_ref())
        .map_err(|e| format!("encrypt: {e}"))?;

    // Packet: [0x01, ephemeral_pub(32), ct+tag]
    let mut intro_packet = Vec::with_capacity(1 + 32 + ct.len());
    intro_packet.push(PACKET_TYPE_INTRO);
    intro_packet.extend_from_slice(ephemeral_public.as_bytes());
    intro_packet.extend_from_slice(&ct);

    println!("gateway: {gateway}");
    println!("gateway pubkey: {GATEWAY_PUBKEY_HEX}");
    println!("intro packet: {} bytes", intro_packet.len());
    println!(
        "  protoc_version: {} (0.2.178 floor 0.2.157)",
        hex::encode(PROTOC_VERSION)
    );
    println!("  inbound_sym_key: {}", hex::encode(inbound_sym_key_bytes));

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    let local = sock.local_addr()?;
    println!("local: {local}");

    // Send a few times like the real client does (NAT traversal / loss tolerance)
    for i in 0..3 {
        let n = sock.send_to(&intro_packet, gateway)?;
        println!("sent attempt {i}: {n} bytes");
        std::thread::sleep(Duration::from_millis(150));
    }

    // Listen for a response
    let mut buf = [0u8; MAX_PACKET];
    match sock.recv_from(&mut buf) {
        Ok((n, from)) => {
            println!("\nreceived {n} bytes from {from}");
            println!("  first byte (type): 0x{:02x}", buf[0]);
            println!("  hex: {}", hex::encode(&buf[..n]));

            if n > 0 && buf[0] == PACKET_TYPE_SYMMETRIC {
                println!("  -> looks like a symmetric (AES-GCM) packet");
                match try_decrypt_symmetric(&buf[..n], &inbound_sym_key_bytes) {
                    Ok(plain) => {
                        println!("  decrypted {} bytes", plain.len());
                        println!("  plain hex: {}", hex::encode(&plain));
                        // Try to decode bincode-ish structure: u32 packet_id, vec len, payload...
                        if plain.len() >= 4 {
                            let packet_id = u32::from_le_bytes(plain[..4].try_into().unwrap());
                            println!("  packet_id (bincode u32 LE): {packet_id}");
                        }
                        println!("  plain utf8-lossy: {:?}", String::from_utf8_lossy(&plain));
                    }
                    Err(e) => println!("  decrypt failed: {e}"),
                }
            } else if n > 0 && buf[0] == PACKET_TYPE_INTRO {
                println!("  -> looks like an intro packet (unexpected from gateway response)");
            } else {
                println!("  -> unknown packet type");
            }
        }
        Err(e) => {
            println!("\nno response: {e}");
            println!("(gateway may have dropped it: bad format/version/key, or unreachable)");
        }
    }

    Ok(())
}

fn try_decrypt_symmetric(
    data: &[u8],
    key_bytes: &[u8; 16],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // symmetric packet layout: [0x02 (1)] [nonce (12)] [ciphertext ...] [tag (16)]
    if data.len() < 1 + NONCE_SIZE + TAG_SIZE {
        return Err("packet too small".into());
    }
    if data[0] != PACKET_TYPE_SYMMETRIC {
        return Err("not a symmetric packet".into());
    }
    let nonce = AesNonce::from_slice(&data[1..1 + NONCE_SIZE]);
    let ciphertext_and_tag = &data[1 + NONCE_SIZE..];
    let cipher = Aes128Gcm::new_from_slice(key_bytes).map_err(|e| format!("key: {e}"))?;
    let plain = cipher
        .decrypt(nonce, ciphertext_and_tag)
        .map_err(|e| format!("aes-gcm decrypt: {e}"))?;
    Ok(plain)
}

fn getrandom(buf: &mut [u8]) {
    // Minimal random fill without adding the rand crate: read from /dev/urandom.
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
    f.read_exact(buf).expect("read urandom");
}
