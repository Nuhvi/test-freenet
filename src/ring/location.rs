//! Ring location derivation helpers (mirrors freenet-core `ring/location.rs`).

use std::net::{IpAddr, SocketAddr};

fn distribution_hash(mut h: u64) -> u64 {
    h = h.wrapping_mul(0x517cc1b727220a95);
    h ^= h >> 32;
    h = h.wrapping_mul(0x4cf5ad432745937f);
    h ^= h >> 28;
    h = h.wrapping_mul(0x2f38a814cad5c4ed);
    h ^= h >> 31;
    h
}

pub(crate) fn location_from_socket_addr(addr: &SocketAddr) -> f64 {
    let input = match addr.ip() {
        IpAddr::V4(v4) => (u32::from(v4) & 0xFFFFFF00) as u64,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                (u32::from(v4) & 0xFFFFFF00) as u64
            } else {
                let seg = v6.segments();
                ((seg[0] as u64) << 32) | ((seg[1] as u64) << 16) | (seg[2] as u64)
            }
        }
    };
    distribution_hash(input) as f64 / u64::MAX as f64
}

pub(crate) fn location_from_bytes(bytes: &[u8]) -> f64 {
    // Same location derivation as freenet-core Location::from(instance_id).
    let mut location = 0.0;
    let mut divisor = 256.0;
    for byte in bytes {
        location += *byte as f64 / divisor;
        divisor *= 256.0;
    }
    if location == 0.0 { 0.0 } else { location }
}
