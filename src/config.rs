//! Gateway endpoints and probe timing configuration.

use std::time::Duration;

#[derive(Clone)]
pub struct Gateway {
    pub label: String,
    pub host: String,
    pub pubkey_hex: String,
}

pub fn default_gateways() -> Vec<Gateway> {
    // Mirrors freenet-core FALLBACK_GATEWAYS in config.rs (and
    // https://freenet.org/keys/gateways.toml).
    vec![
        Gateway {
            label: "gw1".into(),
            host: "gw1.freenet.org:31337".into(),
            pubkey_hex: "25836988b1d2449f7971a3c553dc896619a170d9c6ad46e75c2443778d70585a".into(),
        },
        Gateway {
            label: "gw2".into(),
            host: "gw2.freenet.org:31338".into(),
            pubkey_hex: "a7e93b2b0f6c353a66a115b618547bcb739353f4640f1431cae91833beaf690c".into(),
        },
        Gateway {
            label: "gw3".into(),
            host: "gw3.freenet.org:31336".into(),
            pubkey_hex: "0d4a65d85b0772d46878668ecbad74332aa599dbea947969eb6c99def5adbb62".into(),
        },
    ]
}

pub fn parse_gateway_arg(s: &str) -> Result<Gateway, Box<dyn std::error::Error>> {
    let (host, pubkey) = s
        .split_once(',')
        .ok_or_else(|| format!("--gateway expects HOST:PORT,PUBKEYHEX, got {s:?}"))?;
    let pubkey = pubkey.trim();
    let bytes = hex::decode(pubkey).map_err(|e| format!("invalid gateway pubkey hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "gateway pubkey must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )
        .into());
    }
    let host = host.trim();
    if host.is_empty() {
        return Err("empty gateway address".into());
    }
    Ok(Gateway {
        label: host.to_owned(),
        host: host.to_owned(),
        pubkey_hex: pubkey.to_lowercase(),
    })
}

pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_DIAL_INTERVAL: Duration = Duration::from_millis(200);
pub const DEFAULT_DIAL_ATTEMPTS: usize = 3;
pub const DEFAULT_ROUNDS: usize = 2;
pub const DEFAULT_ROUND_DELAY: Duration = Duration::from_millis(500);

#[derive(Clone, Copy)]
pub struct DialOptions {
    pub timeout: Duration,
    pub interval: Duration,
    pub attempts: usize,
    pub rounds: usize,
    pub round_delay: Duration,
}

#[derive(Clone, Copy)]
pub struct QueryOptions {
    pub htl: usize,
    pub timeout_secs: u64,
    pub dial: Option<DialOptions>,
}
