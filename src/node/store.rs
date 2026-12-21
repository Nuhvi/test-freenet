//! Small on-disk files for the experimental node: local transport identity and
//! the peers we know how to dial again after a restart.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::transport::{BoxError, getrandom};

const IDENTITY_FILE: &str = "identity.key";
const PEERS_FILE: &str = "peers.json";
const PEER_BOOK_VERSION: u32 = 1;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub struct Identity {
    pub secret: StaticSecret,
    pub public: PublicKey,
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), BoxError> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(mode);
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load_or_create_identity(data_dir: &Path) -> Result<Identity, BoxError> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(IDENTITY_FILE);
    let secret_bytes: [u8; 32] = match fs::read_to_string(&path) {
        Ok(text) => {
            let bytes = hex::decode(text.trim()).map_err(|e| format!("identity.key: {e}"))?;
            bytes
                .try_into()
                .map_err(|v: Vec<u8>| format!("identity.key must be 32 bytes, got {}", v.len()))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut bytes = [0u8; 32];
            getrandom(&mut bytes);
            atomic_write(&path, format!("{}\n", hex::encode(bytes)).as_bytes(), 0o600)?;
            bytes
        }
        Err(e) => return Err(e.into()),
    };
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);
    Ok(Identity { secret, public })
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub addr: SocketAddr,
    pub pubkey: String,
    #[serde(default)]
    pub last_success_unix: Option<u64>,
    /// Configured bootstrap seeds stay pinned. Learned ring peers are retried
    /// too, but are not required to discover the network.
    #[serde(default = "default_true")]
    pub bootstrap: bool,
}

#[derive(Serialize, Deserialize)]
struct PeerBookFile {
    version: u32,
    #[serde(default)]
    peers: Vec<PeerRecord>,
}

pub struct PeerBook {
    path: PathBuf,
    peers: Vec<PeerRecord>,
}

impl PeerBook {
    pub fn load(data_dir: &Path) -> Result<Self, BoxError> {
        let path = data_dir.join(PEERS_FILE);
        let file = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<PeerBookFile>(&text)
                .map_err(|e| format!("{}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PeerBookFile {
                version: PEER_BOOK_VERSION,
                peers: Vec::new(),
            },
            Err(e) => return Err(e.into()),
        };
        if file.version != PEER_BOOK_VERSION {
            return Err(format!("unsupported peers.json version {}", file.version).into());
        }
        Ok(Self {
            path,
            peers: file.peers,
        })
    }

    pub fn records(&self) -> &[PeerRecord] {
        &self.peers
    }

    pub fn add_seed(&mut self, addr: SocketAddr, pubkey: [u8; 32]) -> bool {
        self.observe(addr, &hex::encode(pubkey), true)
    }

    /// Record or refresh a peer. Bootstrap pins are never downgraded by a
    /// later learned observation.
    pub fn observe(&mut self, addr: SocketAddr, pubkey: &str, bootstrap: bool) -> bool {
        if let Some(peer) = self.peers.iter_mut().find(|p| p.pubkey == pubkey) {
            let changed = peer.addr != addr || (bootstrap && !peer.bootstrap);
            peer.addr = addr;
            peer.bootstrap |= bootstrap;
            return changed;
        }
        self.peers.push(PeerRecord {
            addr,
            pubkey: pubkey.to_owned(),
            last_success_unix: None,
            bootstrap,
        });
        true
    }

    pub fn remove_learned(&mut self, pubkey: &str) -> bool {
        let before = self.peers.len();
        self.peers
            .retain(|peer| peer.bootstrap || peer.pubkey != pubkey);
        self.peers.len() != before
    }

    pub fn mark_success(&mut self, pubkey: &str, addr: SocketAddr) -> bool {
        let Some(peer) = self.peers.iter_mut().find(|p| p.pubkey == pubkey) else {
            return false;
        };
        peer.addr = addr;
        peer.last_success_unix = Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        );
        true
    }

    pub fn save(&self) -> Result<(), BoxError> {
        let file = PeerBookFile {
            version: PEER_BOOK_VERSION,
            peers: self.peers.clone(),
        };
        let text = serde_json::to_string_pretty(&file)?;
        atomic_write(&self.path, format!("{text}\n").as_bytes(), 0o600)
    }
}
