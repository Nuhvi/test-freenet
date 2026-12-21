//! Experimental from-scratch Freenet node.
//!
//! This slice adds the first ring behavior on top of the transport handshake:
//! persist bootstrap/learned peers, issue a CONNECT join through a gateway,
//! dial returned acceptors, keep verified ring peers alive, route GET requests,
//! and expose a tiny Unix-socket API for a second local process.

mod api;
mod store;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::cli::bs58_decode;
use crate::message::{NetMessage, NetMessageV1, Transaction, TransactionType};
use crate::operations::connect::build_request as build_connect_request;
use crate::operations::connect::wire::{ConnectMsg, PeerAddr, PeerKeyLocation};
use crate::operations::get::{self, GetMsg, GetMsgResult, handle_get};
use crate::query::{QueryResult, StreamState, handle_payload, maybe_decompress};
use crate::ring::location::{location_from_bytes, location_from_socket_addr};
use crate::transport::symmetric_message::{
    OutboundConnection, OutboundConnectionV2, StreamId, SymmetricMessage, SymmetricMessagePayload,
};
use crate::transport::{
    BoxError, MAX_PACKET, PACKET_TYPE_INTRO, PACKET_TYPE_SYMMETRIC, PROTOC_VERSION, build_intro,
    check_compatible, decrypt_intro, decrypt_symmetric_packet, getrandom, send_symmetric,
    symmetric_key, version_summary,
};

use api::{ApiListener, ApiRequest, ApiResponse};
use store::{PeerBook, load_or_create_identity};

const INTRO_INTERVAL: Duration = Duration::from_millis(200);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const PING_INTERVAL: Duration = Duration::from_secs(1);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_BASE: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
const READ_TIMEOUT: Duration = Duration::from_millis(20);

const CONNECT_HTL: usize = 10;
const GET_HTL: usize = 10;
const GET_TIMEOUT: Duration = Duration::from_secs(20);
const JOIN_TIMEOUT: Duration = Duration::from_secs(10);
const JOIN_RETRY_BASE: Duration = Duration::from_secs(2);
const JOIN_RETRY_MAX: Duration = Duration::from_secs(30);
const JOIN_EXPAND_INTERVAL: Duration = Duration::from_secs(15);
const TARGET_RING_PEERS: usize = 3;
const MAX_ACCEPTORS_PER_JOIN: usize = 3;
const STATUS_INTERVAL: Duration = Duration::from_secs(15);

struct Outbound {
    remote_pubkey: [u8; 32],
    local_in_key: [u8; 16],
    intro: Vec<u8>,
    started_at: Instant,
    next_send: Instant,
    deadline: Instant,
}

struct Inbound {
    remote_in_key: [u8; 16],
    local_in_key: [u8; 16],
    remote_version: Option<[u8; 8]>,
    started_at: Instant,
    deadline: Instant,
}

struct Verify {
    conn: Connection,
    confirmation: Vec<u8>,
    started_at: Instant,
    next_send: Instant,
    deadline: Instant,
}

struct Connection {
    local_in_key: [u8; 16],
    remote_in_key: [u8; 16],
    remote_pubkey: Option<[u8; 32]>,
    remote_version: Option<[u8; 8]>,
    inbound: bool,
    connected_at: Instant,
    packets_rx: u64,
    next_packet_id: u32,
    received: VecDeque<u32>,
    last_rx: Instant,
    next_ping: Instant,
}

impl Connection {
    #[allow(clippy::too_many_arguments)]
    fn new(
        local_in_key: [u8; 16],
        remote_in_key: [u8; 16],
        remote_pubkey: Option<[u8; 32]>,
        remote_version: Option<[u8; 8]>,
        inbound: bool,
        now: Instant,
    ) -> Self {
        Self {
            local_in_key,
            remote_in_key,
            remote_pubkey,
            remote_version,
            inbound,
            connected_at: now,
            packets_rx: 0,
            next_packet_id: 1,
            received: VecDeque::new(),
            last_rx: now,
            next_ping: now + PING_INTERVAL,
        }
    }

    fn decode(&self, packet: &[u8]) -> Result<SymmetricMessage, BoxError> {
        let key = symmetric_key(&self.local_in_key)?;
        let plain = decrypt_symmetric_packet(packet, &key)?;
        Ok(bincode::deserialize(&plain)?)
    }

    fn send(
        &mut self,
        socket: &UdpSocket,
        remote_addr: SocketAddr,
        payload: SymmetricMessagePayload,
    ) -> Result<(), BoxError> {
        let msg = SymmetricMessage {
            packet_id: self.next_packet_id,
            confirm_receipt: self.received.iter().rev().take(20).copied().collect(),
            payload,
        };
        self.next_packet_id = self.next_packet_id.wrapping_add(1);
        let bytes = bincode::serialize(&msg)?;
        let key = symmetric_key(&self.remote_in_key)?;
        send_symmetric(socket, remote_addr, &key, &bytes)?;
        Ok(())
    }

    fn send_net(
        &mut self,
        socket: &UdpSocket,
        remote_addr: SocketAddr,
        msg: NetMessage,
    ) -> Result<(), BoxError> {
        let payload = bincode::serialize(&msg)?;
        self.send(
            socket,
            remote_addr,
            SymmetricMessagePayload::ShortMessage { payload },
        )
    }

    fn note_received(&mut self, packet_id: u32, now: Instant) {
        self.last_rx = now;
        self.packets_rx = self.packets_rx.saturating_add(1);
        if !self.received.contains(&packet_id) {
            self.received.push_back(packet_id);
            while self.received.len() > 20 {
                self.received.pop_front();
            }
        }
    }

    fn ping(&mut self, socket: &UdpSocket, remote_addr: SocketAddr, sequence: u64) {
        let _ = self.send(
            socket,
            remote_addr,
            SymmetricMessagePayload::Ping { sequence },
        );
    }
}

#[derive(Default)]
struct Retry {
    failures: u32,
    next: Option<Instant>,
}

struct LocalGet {
    tx: Transaction,
    result: QueryResult,
    streams: BTreeMap<u32, StreamState>,
    stream_txs: BTreeMap<u32, Transaction>,
    outgoing_acks: Vec<(Transaction, StreamId)>,
    client: UnixStream,
    deadline: Instant,
}

#[derive(Clone, Copy)]
struct ForwardedGet {
    upstream: SocketAddr,
    downstream: SocketAddr,
    deadline: Instant,
}

#[derive(Clone, Copy)]
struct RelayStream {
    upstream: SocketAddr,
    deadline: Instant,
}

#[derive(Default)]
struct JoinState {
    tx: Option<Transaction>,
    desired: Option<f64>,
    deadline: Option<Instant>,
    acceptors: HashMap<SocketAddr, [u8; 32]>,
    attempts: u32,
    next_attempt: Option<Instant>,
    joined: bool,
}

struct EventRecord {
    seq: u64,
    uptime_ms: u64,
    kind: &'static str,
    message: String,
}

const MAX_EVENTS: usize = 300;

struct Node {
    socket: UdpSocket,
    local_addr: SocketAddr,
    data_dir: PathBuf,
    started: Instant,
    secret: StaticSecret,
    public: [u8; 32],
    book: PeerBook,
    api: ApiListener,
    events: VecDeque<EventRecord>,
    next_event_seq: u64,
    gateway_addrs: HashSet<SocketAddr>,
    expected_pubkeys: HashMap<SocketAddr, [u8; 32]>,
    own_addr: Option<SocketAddr>,
    own_location: Option<f64>,
    outbound: HashMap<SocketAddr, Outbound>,
    inbound: HashMap<SocketAddr, Inbound>,
    verifying: HashMap<SocketAddr, Verify>,
    connected: HashMap<SocketAddr, Connection>,
    retries: HashMap<String, Retry>,
    join: JoinState,
    local_gets: HashMap<Transaction, LocalGet>,
    forwarded_gets: HashMap<Transaction, ForwardedGet>,
    relay_streams: HashMap<(SocketAddr, u32), RelayStream>,
    last_status: Instant,
}

fn seed_from_arg(arg: &str) -> Result<(SocketAddr, [u8; 32]), BoxError> {
    let (addr, key) = arg
        .split_once(',')
        .ok_or_else(|| format!("--seed expects HOST:PORT,PUBKEYHEX, got {arg:?}"))?;
    let addr = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("could not resolve seed address {addr:?}"))?;
    let key: [u8; 32] = hex::decode(key.trim())
        .map_err(|e| format!("invalid seed public key: {e}"))?
        .try_into()
        .map_err(|v: Vec<u8>| format!("seed public key must be 32 bytes, got {}", v.len()))?;
    Ok((addr, key))
}

fn print_help() {
    println!("Usage:");
    println!("  test-freenet node [--listen ADDR] [--data-dir DIR] [--seed ADDR,PUBKEYHEX]...");
    println!("  test-freenet node get [--socket PATH] <contract-id-base58>");
    println!("  test-freenet node status|connections|ring|peers [--socket PATH]");
    println!("  test-freenet node events [--socket PATH] [--limit N]");
    println!();
    println!("Runs the experimental UDP node: persists identity/peers, boots through a");
    println!("gateway, sends CONNECT to join the ring, dials acceptors, maintains direct");
    println!("ring connections, routes GET, and serves a local Unix-socket API.");
    println!();
    println!("  --listen ADDR    UDP listen address (default: 0.0.0.0:0)");
    println!("  --data-dir DIR   Persistent node directory (default: .freenet-node)");
    println!("  --seed A,K       Add a bootstrap gateway address and public key; repeatable");
    println!("  --socket PATH    Local API socket (default: <data-dir>/node.sock)");
    println!();
    println!("Query commands print JSON snapshots from the running node:");
    println!("  status           Node, observed address, ring/join and connection summary");
    println!("  connections      Established links plus pending handshakes");
    println!("  ring             Connected ring peers sorted by location and distances");
    println!("  peers            Persistent peer book and retry state");
    println!("  events           Recent node events (newest last)");
    println!();
    println!("For `node get`:");
    println!("  --socket PATH    Local API socket (default: .freenet-node/node.sock)");
}

struct Options {
    listen: SocketAddr,
    data_dir: PathBuf,
    seeds: Vec<(SocketAddr, [u8; 32])>,
    api_socket: Option<PathBuf>,
}

fn parse_options(args: Vec<String>) -> Result<Option<Options>, BoxError> {
    let mut listen: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let mut data_dir = PathBuf::from(".freenet-node");
    let mut seeds = Vec::new();
    let mut api_socket = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "--listen" => {
                let value = args.next().ok_or("--listen requires an address")?;
                listen = value
                    .parse()
                    .map_err(|e| format!("invalid --listen {value:?}: {e}"))?;
            }
            "--data-dir" => {
                data_dir = args.next().ok_or("--data-dir requires a path")?.into();
            }
            "--socket" => {
                api_socket = Some(args.next().ok_or("--socket requires a path")?.into());
            }
            "--seed" => {
                let value = args.next().ok_or("--seed requires ADDR,PUBKEYHEX")?;
                seeds.push(seed_from_arg(&value)?);
            }
            other => return Err(format!("unknown node option: {other}").into()),
        }
    }
    Ok(Some(Options {
        listen,
        data_dir,
        seeds,
        api_socket,
    }))
}

pub fn run(args: Vec<String>) -> Result<(), BoxError> {
    if let Some(first) = args.first() {
        match first.as_str() {
            "get" => return api::run_get_client(args[1..].to_vec()),
            "status" | "connections" | "ring" | "peers" | "events" => {
                return api::run_debug_client(first, args[1..].to_vec());
            }
            _ => {}
        }
    }
    let Some(options) = parse_options(args)? else {
        return Ok(());
    };
    let mut node = Node::open(
        &options.data_dir,
        options.listen,
        options.seeds,
        options.api_socket.as_deref(),
    )?;
    node.run()
}

impl Node {
    fn open(
        data_dir: &Path,
        listen: SocketAddr,
        seeds: Vec<(SocketAddr, [u8; 32])>,
        api_socket: Option<&Path>,
    ) -> Result<Self, BoxError> {
        let identity = load_or_create_identity(data_dir)?;
        let mut book = PeerBook::load(data_dir)?;
        let mut changed = false;
        for (addr, pubkey) in seeds {
            changed |= book.add_seed(addr, pubkey);
        }
        if changed {
            book.save()?;
        }

        let socket = UdpSocket::bind(listen)?;
        socket.set_read_timeout(Some(READ_TIMEOUT))?;
        let local_addr = socket.local_addr()?;
        if local_addr.ip().is_loopback()
            && book
                .records()
                .iter()
                .any(|peer| !peer.addr.ip().is_loopback())
        {
            eprintln!(
                "node: warning: listening on loopback but peer book has non-loopback peers; use --listen 0.0.0.0:0"
            );
        }

        let api = if let Some(path) = api_socket {
            ApiListener::bind_path(path)?
        } else {
            ApiListener::bind(data_dir)?
        };

        let mut gateway_addrs = HashSet::new();
        let mut expected_pubkeys = HashMap::new();
        for record in book.records() {
            if record.bootstrap {
                gateway_addrs.insert(record.addr);
            }
            if let Ok(bytes) = hex::decode(&record.pubkey)
                && let Ok(key) = <[u8; 32]>::try_from(bytes)
            {
                expected_pubkeys.insert(record.addr, key);
            }
        }

        let public = *identity.public.as_bytes();
        let now = Instant::now();
        eprintln!(
            "node: listen={local_addr} pubkey={} api={}",
            hex::encode(public),
            api.path.display()
        );
        eprintln!(
            "node: data_dir={} known_peers={} gateways={}",
            data_dir.display(),
            book.records().len(),
            gateway_addrs.len()
        );

        Ok(Self {
            socket,
            local_addr,
            data_dir: data_dir.to_path_buf(),
            started: now,
            secret: identity.secret,
            public,
            book,
            api,
            events: VecDeque::new(),
            next_event_seq: 1,
            gateway_addrs,
            expected_pubkeys,
            own_addr: None,
            own_location: None,
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            verifying: HashMap::new(),
            connected: HashMap::new(),
            retries: HashMap::new(),
            join: JoinState::default(),
            local_gets: HashMap::new(),
            forwarded_gets: HashMap::new(),
            relay_streams: HashMap::new(),
            last_status: now,
        })
    }

    fn record_event(&mut self, kind: &'static str, message: impl Into<String>) {
        let event = EventRecord {
            seq: self.next_event_seq,
            uptime_ms: self.started.elapsed().as_millis() as u64,
            kind,
            message: message.into(),
        };
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.events.push_back(event);
        while self.events.len() > MAX_EVENTS {
            self.events.pop_front();
        }
    }

    fn run(&mut self) -> Result<(), BoxError> {
        let msg = format!(
            "node started listen={} api={} peers={}",
            self.local_addr,
            self.api.path.display(),
            self.book.records().len()
        );
        self.record_event("startup", msg);
        loop {
            let now = Instant::now();
            self.poll(now)?;
            self.tick(Instant::now())?;
        }
    }

    fn poll(&mut self, now: Instant) -> Result<(), BoxError> {
        let mut buf = [0u8; MAX_PACKET];
        match self.socket.recv_from(&mut buf) {
            Ok((n, from)) => self.handle_packet(&buf[..n], from, now)?,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e.into()),
        }
        for (stream, request) in self.api.accept_pending() {
            self.handle_api_request(stream, request, now)?;
        }
        Ok(())
    }

    fn handle_packet(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        match packet.first().copied() {
            Some(PACKET_TYPE_INTRO) => self.handle_intro(packet, from, now),
            Some(PACKET_TYPE_SYMMETRIC) => self.handle_symmetric(packet, from, now),
            _ => Ok(()),
        }
    }

    fn handle_intro(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        let (version, remote_in_key) = match decrypt_intro(&self.secret, packet) {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        let version: [u8; 8] = match version.try_into() {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        if let Err(e) = check_compatible(&version) {
            eprintln!(
                "node: rejected intro from={from} version={}: {e}",
                version_summary(&version)
            );
            return Ok(());
        }

        // A retransmitted intro from an already accepted session: repeat our ACK.
        if let Some(conn) = self.connected.get(&from)
            && conn.remote_in_key == remote_in_key
        {
            return send_ack(&self.socket, from, remote_in_key, conn.local_in_key);
        }
        if let Some(inbound) = self.inbound.get(&from)
            && inbound.remote_in_key == remote_in_key
        {
            return send_ack(
                &self.socket,
                from,
                inbound.remote_in_key,
                inbound.local_in_key,
            );
        }

        // While we have an outbound handshake in progress, keep it. The peer
        // may also be dialing us (CONNECT acceptors do), but treating every
        // incoming intro as a new inbound session abandons our own dial and
        // can leave both sides waiting on the other's confirmation.
        if self.outbound.contains_key(&from) || self.verifying.contains_key(&from) {
            return Ok(());
        }

        // A different intro key from the same address is a new session.
        if self.connected.remove(&from).is_some() {
            eprintln!("node: peer {from} started a new transport session");
        }
        self.inbound.remove(&from);

        let mut local_in_key = [0u8; 16];
        getrandom(&mut local_in_key);
        send_ack(&self.socket, from, remote_in_key, local_in_key)?;
        self.inbound.insert(
            from,
            Inbound {
                remote_in_key,
                local_in_key,
                remote_version: Some(version),
                started_at: now,
                deadline: now + HANDSHAKE_TIMEOUT,
            },
        );
        eprintln!(
            "node: accepted intro from={from} version={}",
            version_summary(&version)
        );
        self.record_event(
            "inbound_intro",
            format!(
                "accepted intro from={from} version={}",
                version_summary(&version)
            ),
        );
        Ok(())
    }

    fn handle_symmetric(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        if self.verifying.contains_key(&from) {
            return self.handle_verifying(packet, from, now);
        }
        if self.inbound.contains_key(&from) {
            return self.handle_inbound(packet, from, now);
        }
        if self.connected.contains_key(&from) {
            return self.handle_connected(packet, from, now);
        }
        if self.outbound.contains_key(&from) {
            return self.handle_outbound(packet, from, now);
        }
        Ok(())
    }

    fn handle_outbound(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        let (local_in_key, remote_pubkey) = {
            let st = &self.outbound[&from];
            (st.local_in_key, st.remote_pubkey)
        };
        let key = symmetric_key(&local_in_key)?;
        let Ok(plain) = decrypt_symmetric_packet(packet, &key) else {
            return Ok(());
        };
        let msg: SymmetricMessage = bincode::deserialize(&plain)?;
        let (remote_in_key, observed_self, remote_version) = match msg.payload {
            SymmetricMessagePayload::AckConnection {
                result: Ok(OutboundConnection { key, remote_addr }),
            } => (key, Some(remote_addr), None),
            SymmetricMessagePayload::AckConnection {
                result: Err(reason),
            } => {
                eprintln!("node: peer {from} rejected handshake: {reason}");
                self.outbound.remove(&from);
                self.peer_failed(from, remote_pubkey, now);
                return Ok(());
            }
            SymmetricMessagePayload::AckConnectionV2 {
                connection:
                    OutboundConnectionV2 {
                        key,
                        remote_addr,
                        protoc_version,
                    },
            } => {
                if let Err(e) = check_compatible(&protoc_version) {
                    eprintln!("node: peer {from} version rejected: {e}");
                    self.outbound.remove(&from);
                    self.peer_failed(from, remote_pubkey, now);
                    return Ok(());
                }
                (key, Some(remote_addr), Some(protoc_version))
            }
            _ => return Ok(()),
        };
        if let Some(observed) = observed_self {
            self.observe_self(observed);
        }

        let mut conn = Connection::new(
            local_in_key,
            remote_in_key,
            Some(remote_pubkey),
            remote_version,
            false,
            now,
        );
        let confirmation = confirmation_bytes(local_in_key, from)?;
        send_symmetric(
            &self.socket,
            from,
            &symmetric_key(&remote_in_key)?,
            &confirmation,
        )?;
        conn.ping(&self.socket, from, 1);
        self.outbound.remove(&from);
        self.verifying.insert(
            from,
            Verify {
                conn,
                confirmation,
                started_at: now,
                next_send: now + INTRO_INTERVAL,
                deadline: now + HANDSHAKE_TIMEOUT,
            },
        );
        eprintln!("node: handshake ack from={from}; verifying");
        Ok(())
    }

    fn handle_verifying(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        let decoded = {
            let st = &self.verifying[&from];
            st.conn.decode(packet)
        };
        let Ok(msg) = decoded else {
            return Ok(());
        };
        match msg.payload {
            SymmetricMessagePayload::Pong { .. } => {
                let mut st = self.verifying.remove(&from).unwrap();
                st.conn.note_received(msg.packet_id, now);
                let pubkey = st.conn.remote_pubkey;
                st.conn.next_ping = now + PING_INTERVAL;
                self.connected.insert(from, st.conn);
                eprintln!("node: connected peer={from} verified=true");
                if let Some(pubkey) = pubkey {
                    self.peer_connected(from, pubkey, now);
                }
            }
            SymmetricMessagePayload::AckConnection { .. }
            | SymmetricMessagePayload::AckConnectionV2 { .. } => {
                let st = self.verifying.get_mut(&from).unwrap();
                let key = symmetric_key(&st.conn.remote_in_key)?;
                send_symmetric(&self.socket, from, &key, &st.confirmation)?;
                st.conn.ping(&self.socket, from, 2);
            }
            SymmetricMessagePayload::Ping { sequence } => {
                let st = self.verifying.get_mut(&from).unwrap();
                st.conn.note_received(msg.packet_id, now);
                st.conn.send(
                    &self.socket,
                    from,
                    SymmetricMessagePayload::Pong { sequence },
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_inbound(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        let (local_in_key, remote_in_key, remote_version) = {
            let st = &self.inbound[&from];
            (st.local_in_key, st.remote_in_key, st.remote_version)
        };
        let key = symmetric_key(&local_in_key)?;
        let Ok(plain) = decrypt_symmetric_packet(packet, &key) else {
            return Ok(());
        };
        let msg: SymmetricMessage = bincode::deserialize(&plain)?;
        if !matches!(
            msg.payload,
            SymmetricMessagePayload::AckConnection { result: Ok(_) }
                | SymmetricMessagePayload::AckConnectionV2 { .. }
        ) {
            return Ok(());
        }
        let remote_pubkey = self.expected_pubkeys.get(&from).copied();
        let mut conn = Connection::new(
            local_in_key,
            remote_in_key,
            remote_pubkey,
            remote_version,
            true,
            now,
        );
        conn.note_received(msg.packet_id, now);
        conn.ping(&self.socket, from, 1);
        self.inbound.remove(&from);
        self.connected.insert(from, conn);
        eprintln!("node: connected peer={from} inbound=true");
        if let Some(pubkey) = remote_pubkey {
            self.peer_connected(from, pubkey, now);
        } else {
            self.record_event(
                "connected",
                format!("inbound connection peer={from} (key unknown)"),
            );
        }
        Ok(())
    }

    fn handle_connected(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        let app_payload = {
            let conn = self.connected.get_mut(&from).unwrap();
            let Ok(msg) = conn.decode(packet) else {
                return Ok(());
            };
            conn.note_received(msg.packet_id, now);
            match msg.payload {
                SymmetricMessagePayload::Ping { sequence } => {
                    conn.send(
                        &self.socket,
                        from,
                        SymmetricMessagePayload::Pong { sequence },
                    )?;
                    None
                }
                SymmetricMessagePayload::Pong { .. }
                | SymmetricMessagePayload::NoOp
                | SymmetricMessagePayload::AckConnection { .. }
                | SymmetricMessagePayload::AckConnectionV2 { .. }
                | SymmetricMessagePayload::Upgrade(_) => None,
                payload @ (SymmetricMessagePayload::ShortMessage { .. }
                | SymmetricMessagePayload::StreamFragment { .. }) => Some(payload),
            }
        };
        if let Some(payload) = app_payload {
            self.handle_app_payload(payload, from, now)?;
        }
        Ok(())
    }

    fn handle_app_payload(
        &mut self,
        payload: SymmetricMessagePayload,
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        match payload {
            SymmetricMessagePayload::ShortMessage { payload } => {
                self.handle_short_message(&payload, from, now)
            }
            symmetric @ SymmetricMessagePayload::StreamFragment { .. } => {
                self.handle_stream_payload(symmetric, from, now)
            }
            _ => Ok(()),
        }
    }

    fn handle_short_message(
        &mut self,
        payload: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        let decompressed = match maybe_decompress(payload) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "node: short_message from={from} decompress failed: {e} ({} bytes)",
                    payload.len()
                );
                return Ok(());
            }
        };
        let bytes = decompressed.as_ref();
        if bytes.len() < 8 {
            eprintln!(
                "node: short_message from={from} too short: {} bytes",
                bytes.len()
            );
            return Ok(());
        }
        let outer = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let inner = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if outer != 0 {
            eprintln!("node: unknown NetMessage variant={outer} from={from}");
            return Ok(());
        }
        let net: NetMessage = match inner {
            // Connect, Get, Aborted. Other NetMessageV1 variants are
            // background DHT traffic that this slice intentionally ignores.
            0 | 2 | 5 => match bincode::deserialize(bytes) {
                Ok(net) => net,
                Err(e) => {
                    eprintln!(
                        "node: failed decoding message type={inner} from={from}: {e:?} ({} bytes) hex={}",
                        bytes.len(),
                        hex::encode(&bytes[..bytes.len().min(160)])
                    );
                    return Ok(());
                }
            },
            _ => return Ok(()),
        };
        match net {
            NetMessage::V1(NetMessageV1::Connect(msg)) => self.handle_connect_msg(msg, from, now),
            NetMessage::V1(NetMessageV1::Get(msg)) => self.handle_get_msg(msg, from, now),
            NetMessage::V1(NetMessageV1::Aborted(tx)) => {
                eprintln!("node: Aborted tx={} from={from}", tx.id);
                if self.local_gets.contains_key(&tx) {
                    self.finish_local_get(&tx, Some("request aborted by network".into()));
                } else if let Some(fwd) = self.forwarded_gets.remove(&tx) {
                    let _ = self.send_net(fwd.upstream, NetMessage::V1(NetMessageV1::Aborted(tx)));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn handle_connect_msg(
        &mut self,
        msg: ConnectMsg,
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        match msg {
            ConnectMsg::Request { id, payload } | ConnectMsg::RequestNative { id, payload, .. } => {
                eprintln!(
                    "node: CONNECT Request tx={} from={from} desired={} (rejecting: leaf node)",
                    id.id, payload.desired_location.0
                );
                let reject = NetMessage::V1(NetMessageV1::Connect(ConnectMsg::Rejected {
                    id,
                    desired_location: payload.desired_location,
                }));
                let _ = self.send_net(from, reject);
            }
            ConnectMsg::Response { id, payload }
            | ConnectMsg::ResponseNative { id, payload, .. } => {
                self.handle_connect_response(id, payload.acceptor, from, now)?;
            }
            ConnectMsg::Rejected {
                id,
                desired_location,
            } => {
                eprintln!(
                    "node: CONNECT Rejected tx={} from={from} desired={}",
                    id.id, desired_location.0
                );
                self.record_event(
                    "join_rejected",
                    format!(
                        "CONNECT Rejected tx={} from={from} desired={}",
                        id.id, desired_location.0
                    ),
                );
                if self.join.tx == Some(id) {
                    self.join.tx = None;
                    self.join.deadline = None;
                    self.schedule_join_retry(now);
                }
            }
            ConnectMsg::ConnectFailed {
                id,
                failed_acceptor_addr,
            } => {
                eprintln!(
                    "node: ConnectFailed tx={} acceptor={failed_acceptor_addr} from={from}",
                    id.id
                );
            }
            ConnectMsg::ObservedAddress { id, address } => {
                eprintln!(
                    "node: CONNECT ObservedAddress tx={} address={address} from={from}",
                    id.id
                );
                self.observe_self(address);
            }
        }
        Ok(())
    }

    fn handle_connect_response(
        &mut self,
        tx: Transaction,
        acceptor: PeerKeyLocation,
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        if self.join.tx != Some(tx) {
            eprintln!(
                "node: ignoring stale CONNECT Response tx={} from={from}",
                tx.id
            );
            return Ok(());
        }
        let Some((addr, pubkey)) = parse_peer_location(&acceptor) else {
            eprintln!(
                "node: CONNECT Response tx={} from={from} has no usable acceptor address/key",
                tx.id
            );
            return Ok(());
        };
        if self.join.acceptors.contains_key(&addr) {
            return Ok(());
        }
        if self.join.acceptors.len() >= MAX_ACCEPTORS_PER_JOIN {
            eprintln!(
                "node: CONNECT Response tx={} ignoring extra acceptor {addr}",
                tx.id
            );
            return Ok(());
        }
        eprintln!(
            "node: CONNECT Response tx={} acceptor={addr} pubkey={} location={:.6}",
            tx.id,
            hex::encode(pubkey),
            location_from_socket_addr(&addr)
        );
        self.record_event(
            "join_response",
            format!(
                "CONNECT Response tx={} acceptor={addr} location={:.6}",
                tx.id,
                location_from_socket_addr(&addr)
            ),
        );
        self.join.acceptors.insert(addr, pubkey);
        self.expected_pubkeys.insert(addr, pubkey);
        if let Some(conn) = self.connected.get(&addr)
            && conn.remote_pubkey == Some(pubkey)
        {
            self.join_succeeded(addr, now);
            return Ok(());
        }
        if !self.is_active(addr) {
            self.start_dial(addr, pubkey, now)?;
        }
        Ok(())
    }

    fn handle_get_msg(
        &mut self,
        msg: GetMsg,
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        if let GetMsg::Request {
            id,
            instance_id,
            fetch_contract,
            htl,
            visited,
            subscribe,
        } = msg
        {
            return self.handle_remote_get_request(
                id,
                instance_id,
                fetch_contract,
                htl,
                visited,
                subscribe,
                from,
                now,
            );
        }
        if let GetMsg::ResponseStreamingAck { id, stream_id } = &msg {
            let downstream = self
                .relay_streams
                .iter()
                .find(|((_, sid), relay)| *sid == stream_id.0 && relay.upstream == from)
                .map(|((downstream, _), _)| *downstream);
            if let Some(downstream) = downstream {
                let ack = NetMessage::V1(NetMessageV1::Get(GetMsg::ResponseStreamingAck {
                    id: *id,
                    stream_id: *stream_id,
                }));
                let _ = self.send_net(downstream, ack);
            }
            return Ok(());
        }

        let Some(tx) = get_msg_tx(&msg) else {
            return Ok(());
        };
        eprintln!(
            "node: incoming GET {} tx={} from={from}",
            get_msg_kind(&msg),
            tx.id
        );
        if self.local_gets.contains_key(&tx) {
            let msg_kind = get_msg_kind(&msg);
            let (terminal, acks) = {
                let op = self.local_gets.get_mut(&tx).unwrap();
                let terminal = handle_get(
                    msg,
                    &mut op.stream_txs,
                    &mut op.outgoing_acks,
                    from,
                    &mut op.result,
                );
                (terminal, std::mem::take(&mut op.outgoing_acks))
            };
            eprintln!(
                "node: GET {} tx={} from={from} terminal={terminal}",
                msg_kind, tx.id
            );
            self.flush_get_acks(from, acks);
            if terminal {
                self.finish_local_get(&tx, None);
            }
            return Ok(());
        }
        if let Some(fwd) = self.forwarded_gets.get(&tx).copied() {
            match &msg {
                GetMsg::ResponseStreaming { stream_id, .. }
                | GetMsg::ResponseCodeHashStreaming { stream_id, .. } => {
                    self.relay_streams.insert(
                        (fwd.downstream, stream_id.0),
                        RelayStream {
                            upstream: fwd.upstream,
                            deadline: now + GET_TIMEOUT,
                        },
                    );
                }
                _ => {
                    self.forwarded_gets.remove(&tx);
                }
            }
            let _ = self.send_net(fwd.upstream, NetMessage::V1(NetMessageV1::Get(msg)));
            return Ok(());
        }
        eprintln!(
            "node: GET response/ack tx={} from={from} has no pending operation",
            tx.id
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_remote_get_request(
        &mut self,
        id: Transaction,
        instance_id: freenet_stdlib::prelude::ContractInstanceId,
        fetch_contract: bool,
        htl: usize,
        visited: crate::operations::visited_peers::VisitedPeers,
        subscribe: bool,
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        let target = location_from_bytes(instance_id.as_bytes());
        eprintln!(
            "node: GET Request tx={} from={from} htl={htl} target_location={target:.6}",
            id.id
        );
        let next = if htl > 1 {
            self.pick_peer(target, Some(from))
        } else {
            None
        };
        if let Some(next) = next {
            let forwarded = GetMsg::Request {
                id,
                instance_id,
                fetch_contract,
                htl: htl - 1,
                visited,
                subscribe,
            };
            if self
                .send_net(next, NetMessage::V1(NetMessageV1::Get(forwarded)))
                .is_ok()
            {
                self.forwarded_gets.insert(
                    id,
                    ForwardedGet {
                        upstream: from,
                        downstream: next,
                        deadline: now + GET_TIMEOUT,
                    },
                );
                eprintln!("node: GET tx={} forwarded to={next}", id.id);
                return Ok(());
            }
        }
        let not_found = GetMsg::Response {
            id,
            instance_id,
            result: GetMsgResult::NotFound,
            hop_count: 0,
        };
        let _ = self.send_net(from, NetMessage::V1(NetMessageV1::Get(not_found)));
        eprintln!("node: GET tx={} responded NotFound (no storage)", id.id);
        Ok(())
    }

    fn handle_stream_payload(
        &mut self,
        payload: SymmetricMessagePayload,
        from: SocketAddr,
        _now: Instant,
    ) -> Result<(), BoxError> {
        let SymmetricMessagePayload::StreamFragment { stream_id, .. } = &payload else {
            return Ok(());
        };
        let sid = stream_id.0;
        let local_tx = self
            .local_gets
            .iter()
            .find(|(_, op)| op.streams.contains_key(&sid) || op.stream_txs.contains_key(&sid))
            .map(|(tx, _)| *tx)
            .or_else(|| {
                // Some peers stream a GET response directly as fragments
                // without a preceding ResponseStreaming header. With a single
                // pending GET there is no ambiguity about the owner.
                if self.local_gets.len() == 1 {
                    self.local_gets.keys().next().copied()
                } else {
                    None
                }
            });
        if let Some(tx) = local_tx {
            let first_fragment = self
                .local_gets
                .get(&tx)
                .is_some_and(|op| !op.streams.contains_key(&sid));
            let (terminal, acks) = {
                let op = self.local_gets.get_mut(&tx).unwrap();
                let terminal = handle_payload(
                    &payload,
                    &mut op.streams,
                    &mut op.stream_txs,
                    &mut op.outgoing_acks,
                    &op.tx,
                    from,
                    &mut op.result,
                );
                (terminal, std::mem::take(&mut op.outgoing_acks))
            };
            if first_fragment || terminal {
                eprintln!(
                    "node: GET stream id={sid} from={from} first={first_fragment} terminal={terminal}"
                );
            }
            self.flush_get_acks(from, acks);
            if terminal {
                self.finish_local_get(&tx, None);
            }
            return Ok(());
        }
        if let Some(relay) = self.relay_streams.get(&(from, sid)).copied() {
            self.send_payload(relay.upstream, payload)?;
            return Ok(());
        }
        // Background traffic or duplicate fragments can arrive for streams this
        // slice does not track (or has already finished). Ignore them quietly.
        Ok(())
    }

    fn handle_api_request(
        &mut self,
        mut stream: UnixStream,
        request: ApiRequest,
        now: Instant,
    ) -> Result<(), BoxError> {
        if let Some(snapshot) = self.debug_snapshot(&request.op, request.limit, now) {
            let _ = api::write_response(&mut stream, &ApiResponse::data(snapshot));
            return Ok(());
        }
        if request.op != "get" {
            let _ = api::write_response(
                &mut stream,
                &ApiResponse::error(format!("unsupported op: {}", request.op)),
            );
            return Ok(());
        }
        let instance_id: [u8; 32] = match bs58_decode(&request.contract)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
        {
            Some(id) => id,
            None => {
                eprintln!("node: API GET rejected invalid contract id");
                let _ = api::write_response(
                    &mut stream,
                    &ApiResponse::error("contract id must decode to 32 bytes (base58)"),
                );
                return Ok(());
            }
        };
        let target = location_from_bytes(&instance_id);
        let Some(peer) = self.pick_peer(target, None) else {
            let _ = api::write_response(
                &mut stream,
                &ApiResponse::error("node has no connected peers for GET"),
            );
            return Ok(());
        };
        let tx = Transaction::new_random(TransactionType::Get);
        let msg = get::build_request(tx, instance_id, GET_HTL);
        let encoded_len = bincode::serialize(&msg).map(|b| b.len()).unwrap_or(0);
        if let Err(e) = self.send_net(peer, msg) {
            let _ = api::write_response(
                &mut stream,
                &ApiResponse::error(format!("send GET to {peer}: {e}")),
            );
            return Ok(());
        }
        eprintln!(
            "node: API GET tx={} contract={} target_location={target:.6} via={peer} bytes={encoded_len}",
            tx.id, request.contract
        );
        self.record_event(
            "get_request",
            format!(
                "API GET tx={} target_location={target:.6} via={peer}",
                tx.id
            ),
        );
        self.local_gets.insert(
            tx,
            LocalGet {
                tx,
                result: QueryResult::default(),
                streams: BTreeMap::new(),
                stream_txs: BTreeMap::new(),
                outgoing_acks: Vec::new(),
                client: stream,
                deadline: now + GET_TIMEOUT,
            },
        );
        Ok(())
    }

    fn debug_snapshot(&self, op: &str, limit: Option<usize>, now: Instant) -> Option<Value> {
        match op {
            "status" => Some(self.status_snapshot(now)),
            "connections" => Some(self.connections_snapshot(now)),
            "ring" => Some(self.ring_snapshot(now)),
            "peers" => Some(self.peers_snapshot(now)),
            "events" => Some(self.events_snapshot(limit.unwrap_or(50))),
            _ => None,
        }
    }

    fn join_snapshot(&self, now: Instant) -> Value {
        let mut acceptors: Vec<_> = self
            .join
            .acceptors
            .iter()
            .map(|(addr, key)| {
                json!({
                    "addr": addr,
                    "pubkey": hex::encode(key),
                    "location": location_from_socket_addr(addr),
                    "connected": self.connected.contains_key(addr),
                })
            })
            .collect();
        acceptors.sort_by_key(|v| v["addr"].as_str().unwrap_or("").to_owned());
        json!({
            "joined": self.join.joined,
            "tx": self.join.tx.map(|tx| tx.id.to_string()),
            "desired_location": self.join.desired,
            "attempts": self.join.attempts,
            "acceptors": acceptors,
            "deadline_in_ms": self.join.deadline.map(|t| remaining_ms(now, t)),
            "next_attempt_in_ms": self.join.next_attempt.map(|t| remaining_ms(now, t)),
        })
    }

    fn status_snapshot(&self, now: Instant) -> Value {
        json!({
            "node": {
                "pubkey": hex::encode(self.public),
                "listen": self.local_addr,
                "data_dir": self.data_dir.display().to_string(),
                "api_socket": self.api.path.display().to_string(),
                "uptime_ms": self.started.elapsed().as_millis() as u64,
            },
            "observed": {
                "addr": self.own_addr,
                "location": self.own_location,
            },
            "ring": {
                "joined": self.join.joined,
                "peer_count": self.ring_peer_count(),
                "target_peer_count": TARGET_RING_PEERS,
                "gateway_count": self.gateway_addrs.len(),
            },
            "connections": {
                "established": self.connected.len(),
                "ring_peers": self.ring_peer_count(),
                "outbound_handshakes": self.outbound.len(),
                "inbound_handshakes": self.inbound.len(),
                "verifying_handshakes": self.verifying.len(),
            },
            "join": self.join_snapshot(now),
            "gets": {
                "pending_local": self.local_gets.len(),
                "forwarded": self.forwarded_gets.len(),
                "relay_streams": self.relay_streams.len(),
            },
            "events_buffered": self.events.len(),
            "last_event_seq": self.next_event_seq.saturating_sub(1),
        })
    }

    fn connections_snapshot(&self, now: Instant) -> Value {
        let mut conns: Vec<_> = self.connected.iter().collect();
        conns.sort_by(|a, b| {
            location_from_socket_addr(a.0).total_cmp(&location_from_socket_addr(b.0))
        });
        let established: Vec<Value> = conns
            .into_iter()
            .map(|(addr, conn)| {
                json!({
                    "addr": addr,
                    "location": location_from_socket_addr(addr),
                    "pubkey": conn.remote_pubkey.map(hex::encode),
                    "ring_peer": conn.remote_pubkey.is_some(),
                    "gateway": self.gateway_addrs.contains(addr),
                    "link": if conn.inbound { "inbound" } else { "outbound" },
                    "remote_version": conn.remote_version.map(|v| version_summary(&v)),
                    "connected_age_ms": elapsed_ms(now, conn.connected_at),
                    "last_rx_age_ms": elapsed_ms(now, conn.last_rx),
                    "next_ping_in_ms": remaining_ms(now, conn.next_ping),
                    "packets_rx": conn.packets_rx,
                    "next_packet_id": conn.next_packet_id,
                })
            })
            .collect();
        let mut outbound: Vec<_> = self.outbound.iter().collect();
        outbound.sort_by_key(|(addr, _)| addr.to_string());
        let outbound: Vec<Value> = outbound
            .into_iter()
            .map(|(addr, st)| {
                json!({
                    "addr": addr,
                    "pubkey": hex::encode(st.remote_pubkey),
                    "location": location_from_socket_addr(addr),
                    "gateway": self.gateway_addrs.contains(addr),
                    "age_ms": elapsed_ms(now, st.started_at),
                    "deadline_in_ms": remaining_ms(now, st.deadline),
                })
            })
            .collect();
        let mut inbound: Vec<_> = self.inbound.iter().collect();
        inbound.sort_by_key(|(addr, _)| addr.to_string());
        let inbound: Vec<Value> = inbound
            .into_iter()
            .map(|(addr, st)| {
                json!({
                    "addr": addr,
                    "location": location_from_socket_addr(addr),
                    "remote_version": st.remote_version.map(|v| version_summary(&v)),
                    "age_ms": elapsed_ms(now, st.started_at),
                    "deadline_in_ms": remaining_ms(now, st.deadline),
                })
            })
            .collect();
        let mut verifying: Vec<_> = self.verifying.iter().collect();
        verifying.sort_by_key(|(addr, _)| addr.to_string());
        let verifying: Vec<Value> = verifying
            .into_iter()
            .map(|(addr, st)| {
                json!({
                    "addr": addr,
                    "pubkey": st.conn.remote_pubkey.map(hex::encode),
                    "location": location_from_socket_addr(addr),
                    "gateway": self.gateway_addrs.contains(addr),
                    "age_ms": elapsed_ms(now, st.started_at),
                    "deadline_in_ms": remaining_ms(now, st.deadline),
                    "packets_rx": st.conn.packets_rx,
                })
            })
            .collect();
        json!({
            "established": established,
            "handshakes": {
                "outbound": outbound,
                "inbound": inbound,
                "verifying": verifying,
            }
        })
    }

    fn ring_snapshot(&self, now: Instant) -> Value {
        let own = self.own_location;
        let mut peers: Vec<_> = self
            .connected
            .iter()
            .filter(|(_, conn)| conn.remote_pubkey.is_some())
            .collect();
        peers.sort_by(|a, b| {
            location_from_socket_addr(a.0).total_cmp(&location_from_socket_addr(b.0))
        });
        let mut nearest_cw: Option<(f64, SocketAddr, f64)> = None;
        let mut nearest_ccw: Option<(f64, SocketAddr, f64)> = None;
        let peer_rows: Vec<Value> = peers
            .into_iter()
            .map(|(addr, conn)| {
                let loc = location_from_socket_addr(addr);
                let cw = own.map(|o| (loc - o).rem_euclid(1.0));
                let ccw = own.map(|o| (o - loc).rem_euclid(1.0));
                let distance = own.map(|o| {
                    let delta = (loc - o).abs();
                    delta.min(1.0 - delta)
                });
                let clock_direction = cw.map(|cw| {
                    if cw <= 0.5 {
                        "clockwise"
                    } else {
                        "counter-clockwise"
                    }
                });
                if let (Some(cw), Some(ccw), Some(distance)) = (cw, ccw, distance) {
                    if nearest_cw.as_ref().is_none_or(|best| cw < best.0) {
                        nearest_cw = Some((cw, *addr, distance));
                    }
                    if nearest_ccw.as_ref().is_none_or(|best| ccw < best.0) {
                        nearest_ccw = Some((ccw, *addr, distance));
                    }
                }
                json!({
                    "addr": addr,
                    "pubkey": conn.remote_pubkey.map(hex::encode),
                    "location": loc,
                    "gateway": self.gateway_addrs.contains(addr),
                    "link": if conn.inbound { "inbound" } else { "outbound" },
                    "shortest_distance_from_own": distance,
                    "clockwise_distance_from_own": cw,
                    "counter_clockwise_distance_from_own": ccw,
                    "direction_from_own": clock_direction,
                    "connected_age_ms": elapsed_ms(now, conn.connected_at),
                    "last_rx_age_ms": elapsed_ms(now, conn.last_rx),
                    "packets_rx": conn.packets_rx,
                    "remote_version": conn.remote_version.map(|v| version_summary(&v)),
                })
            })
            .collect();
        let neighbor = |n: Option<(f64, SocketAddr, f64)>| {
            n.map(|(distance_along, addr, shortest)| {
                json!({
                    "addr": addr,
                    "location": location_from_socket_addr(&addr),
                    "distance_along_ring": distance_along,
                    "shortest_distance": shortest,
                })
            })
        };
        json!({
            "own": {
                "addr": self.own_addr,
                "location": own,
            },
            "joined": self.join.joined,
            "target_peer_count": TARGET_RING_PEERS,
            "peer_count": peer_rows.len(),
            "nearest_clockwise": neighbor(nearest_cw),
            "nearest_counter_clockwise": neighbor(nearest_ccw),
            "peers": peer_rows,
        })
    }

    fn peers_snapshot(&self, now: Instant) -> Value {
        let records: Vec<Value> = self
            .book
            .records()
            .iter()
            .map(|peer| {
                let retry = self.retries.get(&peer.pubkey);
                json!({
                    "addr": peer.addr,
                    "pubkey": peer.pubkey,
                    "location": location_from_socket_addr(&peer.addr),
                    "bootstrap": peer.bootstrap,
                    "connected": self.connected.contains_key(&peer.addr),
                    "last_success_unix": peer.last_success_unix,
                    "failures": retry.map(|r| r.failures).unwrap_or(0),
                    "next_retry_in_ms": retry
                        .and_then(|r| r.next)
                        .map(|t| remaining_ms(now, t)),
                })
            })
            .collect();
        json!({ "count": records.len(), "peers": records })
    }

    fn events_snapshot(&self, limit: usize) -> Value {
        let limit = limit.clamp(1, MAX_EVENTS);
        let mut events: Vec<_> = self.events.iter().rev().take(limit).collect();
        events.reverse();
        let events: Vec<Value> = events
            .into_iter()
            .map(|event| {
                json!({
                    "seq": event.seq,
                    "uptime_ms": event.uptime_ms,
                    "kind": event.kind,
                    "message": event.message,
                })
            })
            .collect();
        json!({
            "buffered": self.events.len(),
            "total": self.next_event_seq.saturating_sub(1),
            "events": events,
        })
    }

    fn finish_local_get(&mut self, tx: &Transaction, error: Option<String>) {
        let Some(op) = self.local_gets.remove(tx) else {
            return;
        };
        let response = if let Some(error) = error {
            ApiResponse::error(error)
        } else if op.result.found {
            let state = op.result.state.unwrap_or_default();
            eprintln!(
                "node: GET complete tx={} found=true hops={} state_bytes={}",
                tx.id,
                op.result.hops.unwrap_or(0),
                state.len()
            );
            ApiResponse {
                ok: true,
                found: Some(true),
                state_hex: Some(hex::encode(state)),
                key: op.result.key,
                hops: op.result.hops,
                data: None,
                error: None,
            }
        } else if op.result.not_found {
            eprintln!(
                "node: GET complete tx={} found=false hops={}",
                tx.id,
                op.result.hops.unwrap_or(0)
            );
            ApiResponse {
                ok: true,
                found: Some(false),
                state_hex: None,
                key: op.result.key,
                hops: op.result.hops,
                data: None,
                error: None,
            }
        } else if op.result.aborted {
            ApiResponse::error("request aborted")
        } else {
            ApiResponse::error("GET finished without a result")
        };
        let mut client = op.client;
        if let Err(e) = api::write_response(&mut client, &response) {
            eprintln!("node: failed writing API response tx={}: {e}", tx.id);
        } else if response.ok {
            self.record_event(
                "get_complete",
                format!(
                    "API GET tx={} found={} state_bytes={}",
                    tx.id,
                    response.found.unwrap_or(false),
                    response
                        .state_hex
                        .as_ref()
                        .map(|s| s.len() / 2)
                        .unwrap_or(0)
                ),
            );
        }
    }

    fn flush_get_acks(&mut self, to: SocketAddr, acks: Vec<(Transaction, StreamId)>) {
        for (id, stream_id) in acks {
            let ack = NetMessage::V1(NetMessageV1::Get(GetMsg::ResponseStreamingAck {
                id,
                stream_id,
            }));
            if let Err(e) = self.send_net(to, ack) {
                eprintln!("node: stream ack to={to} failed: {e}");
            }
        }
    }

    fn send_net(&mut self, to: SocketAddr, msg: NetMessage) -> Result<(), BoxError> {
        let Some(conn) = self.connected.get_mut(&to) else {
            return Err(format!("not connected to {to}").into());
        };
        conn.send_net(&self.socket, to, msg)
    }

    fn send_payload(
        &mut self,
        to: SocketAddr,
        payload: SymmetricMessagePayload,
    ) -> Result<(), BoxError> {
        let Some(conn) = self.connected.get_mut(&to) else {
            return Err(format!("not connected to {to}").into());
        };
        conn.send(&self.socket, to, payload)
    }

    fn pick_peer(&self, target: f64, exclude: Option<SocketAddr>) -> Option<SocketAddr> {
        self.connected
            .iter()
            .filter(|(addr, conn)| conn.remote_pubkey.is_some() && Some(**addr) != exclude)
            .map(|(addr, _)| {
                let loc = location_from_socket_addr(addr);
                let delta = (loc - target).abs();
                let dist = delta.min(1.0 - delta);
                (*addr, dist)
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(addr, _)| addr)
    }

    fn observe_self(&mut self, observed: SocketAddr) {
        if observed.ip().is_unspecified() {
            return;
        }
        let loc = location_from_socket_addr(&observed);
        if self.own_addr != Some(observed) {
            eprintln!("node: observed self={observed} ring_location={loc:.9}");
            self.record_event(
                "observed_self",
                format!("observed self={observed} ring_location={loc:.9}"),
            );
            self.own_addr = Some(observed);
            self.own_location = Some(loc);
        }
    }

    fn peer_connected(&mut self, addr: SocketAddr, pubkey: [u8; 32], now: Instant) {
        let key_hex = hex::encode(pubkey);
        let changed = self.book.observe(addr, &key_hex, false);
        let saved = self.book.mark_success(&key_hex, addr);
        if (changed || saved)
            && let Err(e) = self.book.save()
        {
            eprintln!("node: failed saving peer book: {e}");
        }
        self.expected_pubkeys.insert(addr, pubkey);
        self.retries.remove(&key_hex);
        eprintln!(
            "node: ring peer addr={addr} pubkey={key_hex} location={:.6} total_ring_peers={}",
            location_from_socket_addr(&addr),
            self.ring_peer_count()
        );
        self.record_event(
            "peer_connected",
            format!(
                "ring peer addr={addr} pubkey={key_hex} location={:.6} ring_peers={}",
                location_from_socket_addr(&addr),
                self.ring_peer_count()
            ),
        );
        if self.join.acceptors.get(&addr) == Some(&pubkey) {
            self.join_succeeded(addr, now);
        }
    }

    fn join_succeeded(&mut self, addr: SocketAddr, now: Instant) {
        if !self.join.joined {
            self.join.joined = true;
            self.join.attempts = 0;
            self.join.next_attempt = Some(now + JOIN_EXPAND_INTERVAL);
            eprintln!(
                "node: *** RING JOINED *** via={addr} ring_peers={} own_location={}",
                self.ring_peer_count(),
                self.own_location
                    .map(|l| format!("{l:.9}"))
                    .unwrap_or_else(|| "unknown".into())
            );
            self.record_event(
                "ring_joined",
                format!(
                    "RING JOINED via={addr} ring_peers={} own_location={}",
                    self.ring_peer_count(),
                    self.own_location
                        .map(|l| format!("{l:.9}"))
                        .unwrap_or_else(|| "unknown".into())
                ),
            );
        } else {
            eprintln!(
                "node: join acceptor connected addr={addr} ring_peers={}",
                self.ring_peer_count()
            );
        }
    }

    fn ring_peer_count(&self) -> usize {
        self.connected
            .values()
            .filter(|conn| conn.remote_pubkey.is_some())
            .count()
    }

    fn connected_gateway(&self) -> Option<SocketAddr> {
        self.connected
            .keys()
            .copied()
            .find(|addr| self.gateway_addrs.contains(addr))
    }

    fn schedule_join_retry(&mut self, now: Instant) {
        if self.join.joined {
            self.join.next_attempt = Some(now + JOIN_EXPAND_INTERVAL);
            return;
        }
        self.join.attempts = self.join.attempts.saturating_add(1);
        let shift = self.join.attempts.saturating_sub(1).min(5);
        let delay = JOIN_RETRY_BASE
            .saturating_mul(1u32 << shift)
            .min(JOIN_RETRY_MAX);
        self.join.next_attempt = Some(now + delay);
        eprintln!(
            "node: retrying CONNECT in {}s (attempts={})",
            delay.as_secs(),
            self.join.attempts
        );
    }

    fn start_join(&mut self, gateway: SocketAddr, now: Instant) -> Result<(), BoxError> {
        let Some(own_location) = self.own_location else {
            return Ok(());
        };
        // First attempt targets our own ring location. After failures, pick a
        // random target so we do not keep retrying the same saturated or
        // unreachable neighborhood.
        let desired = if self.join.attempts == 0 {
            own_location
        } else {
            let mut bytes = [0u8; 8];
            getrandom(&mut bytes);
            (u64::from_le_bytes(bytes) as f64) / (u64::MAX as f64)
        };
        let tx = Transaction::new_random(TransactionType::Connect);
        let msg = build_connect_request(tx, desired, self.public, CONNECT_HTL);
        if let Err(e) = self.send_net(gateway, msg) {
            eprintln!("node: failed sending CONNECT to gateway {gateway}: {e}");
            self.schedule_join_retry(now);
            return Ok(());
        }
        self.join.tx = Some(tx);
        self.join.desired = Some(desired);
        self.join.deadline = Some(now + JOIN_TIMEOUT);
        self.join.acceptors.clear();
        self.join.next_attempt = None;
        self.record_event(
            "join_request",
            format!(
                "CONNECT tx={} via={gateway} own_location={own_location:.9} desired={desired:.9} attempt={}",
                tx.id, self.join.attempts
            ),
        );
        eprintln!(
            "node: > CONNECT Request tx={} via={gateway} own_location={own_location:.9} desired_location={desired:.9} attempt={}",
            tx.id, self.join.attempts
        );
        Ok(())
    }

    fn tick_join(&mut self, now: Instant) -> Result<(), BoxError> {
        if self.join.tx.is_some() && self.join.deadline.is_some_and(|d| now >= d) {
            let tx = self.join.tx.take();
            self.join.deadline = None;
            eprintln!(
                "node: CONNECT tx={} timed out (acceptors={} ring_peers={})",
                tx.map(|t| t.id.to_string()).unwrap_or_default(),
                self.join.acceptors.len(),
                self.ring_peer_count()
            );
            self.record_event(
                "join_timeout",
                format!(
                    "CONNECT tx={} timed out (acceptors={} ring_peers={})",
                    tx.map(|t| t.id.to_string()).unwrap_or_default(),
                    self.join.acceptors.len(),
                    self.ring_peer_count()
                ),
            );
            self.schedule_join_retry(now);
        }

        let need_join = !self.join.joined || self.ring_peer_count() < TARGET_RING_PEERS;
        let due = self.join.next_attempt.is_none_or(|next| now >= next);
        if self.join.tx.is_none()
            && need_join
            && due
            && let Some(gateway) = self.connected_gateway()
        {
            self.start_join(gateway, now)?;
        }
        Ok(())
    }

    fn peer_failed(&mut self, addr: SocketAddr, pubkey: [u8; 32], now: Instant) {
        let hex_key = hex::encode(pubkey);
        if self.join.acceptors.get(&addr) == Some(&pubkey) {
            let tx = self.join.tx;
            if let Some(tx) = tx
                && let Some(gateway) = self.connected_gateway()
            {
                let failed = NetMessage::V1(NetMessageV1::Connect(ConnectMsg::ConnectFailed {
                    id: tx,
                    failed_acceptor_addr: addr,
                }));
                if let Err(e) = self.send_net(gateway, failed) {
                    eprintln!("node: failed sending ConnectFailed to {gateway}: {e}");
                } else {
                    eprintln!(
                        "node: > ConnectFailed tx={} acceptor={addr} via={gateway}",
                        tx.id
                    );
                }
            }
            self.join.acceptors.remove(&addr);
        }
        self.remote_failed(&hex_key, now);
    }

    fn tick(&mut self, now: Instant) -> Result<(), BoxError> {
        // Retry outbound handshakes.
        let send: Vec<_> = self
            .outbound
            .iter()
            .filter(|(_, st)| now >= st.next_send)
            .map(|(addr, _)| *addr)
            .collect();
        for addr in send {
            if let Some(st) = self.outbound.get_mut(&addr) {
                let _ = self.socket.send_to(&st.intro, addr);
                st.next_send = now + INTRO_INTERVAL;
            }
        }
        let expired: Vec<_> = self
            .outbound
            .iter()
            .filter(|(_, st)| now >= st.deadline)
            .map(|(addr, st)| (*addr, st.remote_pubkey))
            .collect();
        for (addr, pubkey) in expired {
            self.outbound.remove(&addr);
            eprintln!("node: handshake timed out peer={addr}");
            self.peer_failed(addr, pubkey, now);
        }

        // Resend confirmation/ping until the peer proves it can answer.
        let send: Vec<_> = self
            .verifying
            .iter()
            .filter(|(_, st)| now >= st.next_send)
            .map(|(addr, _)| *addr)
            .collect();
        for addr in send {
            if let Some(st) = self.verifying.get_mut(&addr) {
                if let Ok(key) = symmetric_key(&st.conn.remote_in_key) {
                    let _ = send_symmetric(&self.socket, addr, &key, &st.confirmation);
                }
                st.conn.ping(&self.socket, addr, 3);
                st.next_send = now + INTRO_INTERVAL;
            }
        }
        let expired: Vec<_> = self
            .verifying
            .iter()
            .filter(|(_, st)| now >= st.deadline)
            .map(|(addr, st)| (*addr, st.conn.remote_pubkey))
            .collect();
        for (addr, pubkey) in expired {
            self.verifying.remove(&addr);
            eprintln!("node: verification timed out peer={addr}");
            if let Some(pubkey) = pubkey {
                self.peer_failed(addr, pubkey, now);
            }
        }

        // Forget half-open inbound handshakes.
        self.inbound.retain(|addr, st| {
            let keep = now < st.deadline;
            if !keep {
                eprintln!("node: inbound handshake expired peer={addr}");
            }
            keep
        });

        // Keep established connections alive, and drop silent ones.
        let mut disconnected = Vec::new();
        for (addr, conn) in &mut self.connected {
            if now >= conn.next_ping {
                conn.ping(&self.socket, *addr, 0);
                conn.next_ping = now + PING_INTERVAL;
            }
            if now.duration_since(conn.last_rx) >= CONNECTION_TIMEOUT {
                disconnected.push((*addr, conn.remote_pubkey));
            }
        }
        for (addr, pubkey) in disconnected {
            self.connected.remove(&addr);
            eprintln!("node: connection timed out peer={addr}");
            self.record_event(
                "connection_timeout",
                format!("connection timed out peer={addr}"),
            );
            if let Some(pubkey) = pubkey {
                self.remote_failed(&hex::encode(pubkey), now);
            }
        }

        self.dial_known_peers(now);
        self.tick_join(now)?;
        self.tick_get_operations(now);

        if now.duration_since(self.last_status) >= STATUS_INTERVAL {
            self.last_status = now;
            eprintln!(
                "node: status connected={} ring_peers={} joined={} join_tx={} acceptors={} pending_gets={} forwarded_gets={}",
                self.connected.len(),
                self.ring_peer_count(),
                self.join.joined,
                self.join
                    .tx
                    .map(|t| t.id.to_string())
                    .unwrap_or_else(|| "-".into()),
                self.join.acceptors.len(),
                self.local_gets.len(),
                self.forwarded_gets.len()
            );
        }
        Ok(())
    }

    fn tick_get_operations(&mut self, now: Instant) {
        let expired_local: Vec<Transaction> = self
            .local_gets
            .iter()
            .filter(|(_, op)| now >= op.deadline)
            .map(|(tx, _)| *tx)
            .collect();
        for tx in expired_local {
            eprintln!("node: GET tx={} timed out", tx.id);
            self.finish_local_get(&tx, Some("GET timed out".into()));
        }
        let expired_forwarded: Vec<Transaction> = self
            .forwarded_gets
            .iter()
            .filter(|(_, op)| now >= op.deadline)
            .map(|(tx, _)| *tx)
            .collect();
        for tx in expired_forwarded {
            self.forwarded_gets.remove(&tx);
        }
        self.relay_streams.retain(|_, relay| now < relay.deadline);
    }

    fn dial_known_peers(&mut self, now: Instant) {
        let records = self.book.records().to_vec();
        for record in records {
            if self.is_active(record.addr) {
                continue;
            }
            let Ok(pubkey_bytes) = hex::decode(&record.pubkey) else {
                continue;
            };
            let Ok(remote_pubkey) = <[u8; 32]>::try_from(pubkey_bytes) else {
                continue;
            };
            let due = self
                .retries
                .get(&record.pubkey)
                .and_then(|r| r.next)
                .is_none_or(|next| now >= next);
            if !due {
                continue;
            }
            if let Err(e) = self.start_dial(record.addr, remote_pubkey, now) {
                eprintln!("node: dial {} failed: {e}", record.addr);
            }
        }
    }

    fn start_dial(
        &mut self,
        addr: SocketAddr,
        remote_pubkey: [u8; 32],
        now: Instant,
    ) -> Result<(), BoxError> {
        if self.is_active(addr) {
            return Ok(());
        }
        let mut local_in_key = [0u8; 16];
        getrandom(&mut local_in_key);
        let intro = build_intro(&PublicKey::from(remote_pubkey), &local_in_key)?;
        eprintln!(
            "node: dialing peer={addr} pubkey={} location={:.6}",
            hex::encode(remote_pubkey),
            location_from_socket_addr(&addr)
        );
        self.record_event(
            "dial",
            format!(
                "dialing peer={addr} pubkey={} location={:.6}",
                hex::encode(remote_pubkey),
                location_from_socket_addr(&addr)
            ),
        );
        self.expected_pubkeys.insert(addr, remote_pubkey);
        self.outbound.insert(
            addr,
            Outbound {
                remote_pubkey,
                local_in_key,
                intro,
                started_at: now,
                next_send: now,
                deadline: now + HANDSHAKE_TIMEOUT,
            },
        );
        Ok(())
    }

    fn is_active(&self, addr: SocketAddr) -> bool {
        self.outbound.contains_key(&addr)
            || self.inbound.contains_key(&addr)
            || self.verifying.contains_key(&addr)
            || self.connected.contains_key(&addr)
    }

    fn remote_failed(&mut self, pubkey_hex: &str, now: Instant) {
        let learned = self
            .book
            .records()
            .iter()
            .any(|p| p.pubkey == pubkey_hex && !p.bootstrap);
        let retry = self.retries.entry(pubkey_hex.to_owned()).or_default();
        retry.failures = retry.failures.saturating_add(1);
        let shift = retry.failures.saturating_sub(1).min(6);
        let delay = RETRY_BASE.saturating_mul(1u32 << shift).min(RETRY_MAX);
        retry.next = Some(now + delay);
        eprintln!(
            "node: retry peer={pubkey_hex} in {}s (failures={})",
            delay.as_secs(),
            retry.failures
        );
        let failures = retry.failures;
        self.record_event(
            "peer_retry",
            format!(
                "retry peer={pubkey_hex} in {}s (failures={failures})",
                delay.as_secs()
            ),
        );
        if learned && failures >= 3 {
            self.retries.remove(pubkey_hex);
            if self.book.remove_learned(pubkey_hex) {
                let _ = self.book.save();
            }
            eprintln!("node: dropped unreachable learned peer={pubkey_hex} after 3 failures");
            self.record_event(
                "peer_dropped",
                format!("dropped unreachable learned peer={pubkey_hex} after 3 failures"),
            );
        }
    }
}

fn elapsed_ms(now: Instant, earlier: Instant) -> u64 {
    now.saturating_duration_since(earlier).as_millis() as u64
}

fn remaining_ms(now: Instant, later: Instant) -> u64 {
    later.saturating_duration_since(now).as_millis() as u64
}

fn parse_peer_location(peer: &PeerKeyLocation) -> Option<(SocketAddr, [u8; 32])> {
    let pubkey: [u8; 32] = peer.pub_key.0.as_slice().try_into().ok()?;
    let addr = match peer.peer_addr {
        PeerAddr::Known(addr) => addr,
        PeerAddr::Unknown => return None,
    };
    Some((addr, pubkey))
}

fn get_msg_tx(msg: &GetMsg) -> Option<Transaction> {
    match msg {
        GetMsg::Request { id, .. }
        | GetMsg::Response { id, .. }
        | GetMsg::ResponseStreaming { id, .. }
        | GetMsg::ResponseStreamingAck { id, .. }
        | GetMsg::ForwardingAck { id, .. }
        | GetMsg::ResponseCodeHash { id, .. }
        | GetMsg::ResponseCodeHashStreaming { id, .. }
        | GetMsg::FetchCode { id, .. }
        | GetMsg::CodeResponse { id, .. }
        | GetMsg::CodeResponseStreaming { id, .. } => Some(*id),
    }
}

fn get_msg_kind(msg: &GetMsg) -> &'static str {
    match msg {
        GetMsg::Request { .. } => "Request",
        GetMsg::Response { .. } => "Response",
        GetMsg::ResponseStreaming { .. } => "ResponseStreaming",
        GetMsg::ResponseStreamingAck { .. } => "ResponseStreamingAck",
        GetMsg::ForwardingAck { .. } => "ForwardingAck",
        GetMsg::ResponseCodeHash { .. } => "ResponseCodeHash",
        GetMsg::ResponseCodeHashStreaming { .. } => "ResponseCodeHashStreaming",
        GetMsg::FetchCode { .. } => "FetchCode",
        GetMsg::CodeResponse { .. } => "CodeResponse",
        GetMsg::CodeResponseStreaming { .. } => "CodeResponseStreaming",
    }
}

fn send_ack(
    socket: &UdpSocket,
    to: SocketAddr,
    remote_in_key: [u8; 16],
    local_in_key: [u8; 16],
) -> Result<(), BoxError> {
    let msg = SymmetricMessage {
        packet_id: 0,
        confirm_receipt: Vec::new(),
        payload: SymmetricMessagePayload::AckConnectionV2 {
            connection: OutboundConnectionV2 {
                key: local_in_key,
                remote_addr: to,
                protoc_version: PROTOC_VERSION,
            },
        },
    };
    let bytes = bincode::serialize(&msg)?;
    let key = symmetric_key(&remote_in_key)?;
    send_symmetric(socket, to, &key, &bytes)
}

fn confirmation_bytes(
    local_in_key: [u8; 16],
    remote_addr: SocketAddr,
) -> Result<Vec<u8>, BoxError> {
    let msg = SymmetricMessage {
        packet_id: 0,
        confirm_receipt: Vec::new(),
        payload: SymmetricMessagePayload::AckConnection {
            result: Ok(OutboundConnection {
                key: local_in_key,
                remote_addr,
            }),
        },
    };
    Ok(bincode::serialize(&msg)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "test-freenet-node-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn pump_until(a: &mut Node, b: &mut Node, mut done: impl FnMut(&Node, &Node) -> bool) {
        for _ in 0..400 {
            let now = Instant::now();
            a.poll(now).unwrap();
            b.poll(now).unwrap();
            let now = Instant::now();
            a.tick(now).unwrap();
            b.tick(now).unwrap();
            if done(a, b) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("nodes did not reach the expected state");
    }

    #[test]
    fn handshakes_and_reconnects_from_peer_book() {
        let root = temp_dir();
        let dir_b = root.join("b");
        let dir_a = root.join("a");
        let mut b = Node::open(&dir_b, "127.0.0.1:0".parse().unwrap(), Vec::new(), None).unwrap();
        let b_addr = b.socket.local_addr().unwrap();
        let b_pubkey = hex::encode(PublicKey::from(&b.secret).as_bytes());

        let mut a = Node::open(
            &dir_a,
            "127.0.0.1:0".parse().unwrap(),
            vec![(b_addr, PublicKey::from(&b.secret).to_bytes())],
            None,
        )
        .unwrap();
        let a_pubkey = hex::encode(PublicKey::from(&a.secret).as_bytes());
        pump_until(&mut a, &mut b, |a, b| {
            a.connected.contains_key(&b_addr) && !b.connected.is_empty()
        });
        let status = a.status_snapshot(Instant::now());
        assert_eq!(status["connections"]["established"], 1);
        assert_eq!(status["connections"]["ring_peers"], 1);
        assert_eq!(a.ring_snapshot(Instant::now())["peer_count"], 1);
        assert_eq!(
            a.connections_snapshot(Instant::now())["established"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(
            !a.events_snapshot(10)["events"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            fs::read_to_string(dir_a.join("peers.json"))
                .unwrap()
                .contains(&b_pubkey)
        );

        // A cold restart loses every live socket/key. A rebuilds the connection
        // from its saved identity and peer book, with no seed argument.
        drop(a);
        let mut a2 = Node::open(&dir_a, "127.0.0.1:0".parse().unwrap(), Vec::new(), None).unwrap();
        assert_eq!(
            a_pubkey,
            hex::encode(PublicKey::from(&a2.secret).as_bytes())
        );
        pump_until(&mut a2, &mut b, |a2, _| a2.connected.contains_key(&b_addr));

        drop(a2);
        drop(b);
        let _ = fs::remove_dir_all(root);
    }
}
