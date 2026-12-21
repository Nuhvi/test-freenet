//! First node slice: a tiny UDP peer that persists its identity and the peers
//! it can dial, completes the transport handshake in both directions, and keeps
//! a connection alive with Ping/Pong. No ring or contract handling yet.

mod store;

use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use x25519_dalek::{PublicKey, StaticSecret};

use crate::transport::symmetric_message::{
    OutboundConnection, OutboundConnectionV2, SymmetricMessage, SymmetricMessagePayload,
};
use crate::transport::{
    BoxError, MAX_PACKET, PACKET_TYPE_INTRO, PACKET_TYPE_SYMMETRIC, PROTOC_VERSION, build_intro,
    check_compatible, decrypt_intro, decrypt_symmetric_packet, getrandom, send_symmetric,
    symmetric_key, version_summary,
};

use store::{PeerBook, load_or_create_identity};

const INTRO_INTERVAL: Duration = Duration::from_millis(200);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const PING_INTERVAL: Duration = Duration::from_secs(1);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_BASE: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
const READ_TIMEOUT: Duration = Duration::from_millis(20);

struct Outbound {
    remote_pubkey: [u8; 32],
    local_in_key: [u8; 16],
    intro: Vec<u8>,
    next_send: Instant,
    deadline: Instant,
}

struct Inbound {
    remote_in_key: [u8; 16],
    local_in_key: [u8; 16],
    deadline: Instant,
}

struct Verify {
    conn: Connection,
    confirmation: Vec<u8>,
    next_send: Instant,
    deadline: Instant,
}

struct Connection {
    local_in_key: [u8; 16],
    remote_in_key: [u8; 16],
    remote_pubkey: Option<[u8; 32]>,
    next_packet_id: u32,
    received: VecDeque<u32>,
    last_rx: Instant,
    next_ping: Instant,
}

impl Connection {
    fn new(
        local_in_key: [u8; 16],
        remote_in_key: [u8; 16],
        remote_pubkey: Option<[u8; 32]>,
        now: Instant,
    ) -> Self {
        Self {
            local_in_key,
            remote_in_key,
            remote_pubkey,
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

    fn note_received(&mut self, packet_id: u32, now: Instant) {
        self.last_rx = now;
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

struct Node {
    socket: UdpSocket,
    secret: StaticSecret,
    book: PeerBook,
    outbound: HashMap<SocketAddr, Outbound>,
    inbound: HashMap<SocketAddr, Inbound>,
    verifying: HashMap<SocketAddr, Verify>,
    connected: HashMap<SocketAddr, Connection>,
    retries: HashMap<String, Retry>,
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
    println!();
    println!("Runs the minimal experimental node. It stores its transport identity and");
    println!("known peer addresses under --data-dir, accepts incoming handshakes, dials");
    println!("known peers, and keeps verified connections alive with Ping/Pong.");
    println!();
    println!("  --listen ADDR    UDP listen address (default: 0.0.0.0:0)");
    println!("  --data-dir DIR   Persistent node directory (default: .freenet-node)");
    println!("  --seed A,K       Add a dialable peer address and public key; repeatable");
}

struct Options {
    listen: SocketAddr,
    data_dir: PathBuf,
    seeds: Vec<(SocketAddr, [u8; 32])>,
}

fn parse_options(args: Vec<String>) -> Result<Option<Options>, BoxError> {
    let mut listen: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let mut data_dir = PathBuf::from(".freenet-node");
    let mut seeds = Vec::new();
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
    }))
}

pub fn run(args: Vec<String>) -> Result<(), BoxError> {
    let Some(options) = parse_options(args)? else {
        return Ok(());
    };
    let mut node = Node::open(&options.data_dir, options.listen, options.seeds)?;
    node.run()
}

impl Node {
    fn open(
        data_dir: &std::path::Path,
        listen: SocketAddr,
        seeds: Vec<(SocketAddr, [u8; 32])>,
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
        eprintln!(
            "node: listen={local_addr} pubkey={}",
            hex::encode(identity.public.as_bytes())
        );
        eprintln!(
            "node: data_dir={} known_peers={}",
            data_dir.display(),
            book.records().len()
        );

        Ok(Self {
            socket,
            secret: identity.secret,
            book,
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            verifying: HashMap::new(),
            connected: HashMap::new(),
            retries: HashMap::new(),
        })
    }

    fn run(&mut self) -> Result<(), BoxError> {
        loop {
            self.poll()?;
            self.tick(Instant::now());
        }
    }

    fn poll(&mut self) -> Result<(), BoxError> {
        let mut buf = [0u8; MAX_PACKET];
        match self.socket.recv_from(&mut buf) {
            Ok((n, from)) => self.handle_packet(&buf[..n], from, Instant::now()),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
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

        // A different intro key from the same address is a new session. Replace
        // any old state for that address; established state will time out if this
        // handshake does not complete.
        self.outbound.remove(&from);
        self.verifying.remove(&from);
        self.connected.remove(&from);
        self.inbound.remove(&from);

        let mut local_in_key = [0u8; 16];
        getrandom(&mut local_in_key);
        send_ack(&self.socket, from, remote_in_key, local_in_key)?;
        self.inbound.insert(
            from,
            Inbound {
                remote_in_key,
                local_in_key,
                deadline: now + HANDSHAKE_TIMEOUT,
            },
        );
        eprintln!(
            "node: accepted intro from={from} version={}",
            version_summary(&version)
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
        let remote_in_key = match msg.payload {
            SymmetricMessagePayload::AckConnection {
                result: Ok(OutboundConnection { key, .. }),
            } => key,
            SymmetricMessagePayload::AckConnection {
                result: Err(reason),
            } => {
                eprintln!("node: peer {from} rejected handshake: {reason}");
                self.outbound.remove(&from);
                self.remote_failed(&hex::encode(remote_pubkey), now);
                return Ok(());
            }
            SymmetricMessagePayload::AckConnectionV2 {
                connection:
                    OutboundConnectionV2 {
                        key,
                        protoc_version,
                        ..
                    },
            } => {
                if let Err(e) = check_compatible(&protoc_version) {
                    eprintln!("node: peer {from} version rejected: {e}");
                    self.outbound.remove(&from);
                    self.remote_failed(&hex::encode(remote_pubkey), now);
                    return Ok(());
                }
                key
            }
            _ => return Ok(()),
        };

        let mut conn = Connection::new(local_in_key, remote_in_key, Some(remote_pubkey), now);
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
                    let hex_key = hex::encode(pubkey);
                    if self.book.mark_success(&hex_key, from) {
                        self.book.save()?;
                        eprintln!("node: saved peer={from} pubkey={hex_key}");
                    }
                    self.retries.remove(&hex_key);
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
        let (local_in_key, remote_in_key) = {
            let st = &self.inbound[&from];
            (st.local_in_key, st.remote_in_key)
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
        let mut conn = Connection::new(local_in_key, remote_in_key, None, now);
        conn.note_received(msg.packet_id, now);
        conn.ping(&self.socket, from, 1);
        self.inbound.remove(&from);
        self.connected.insert(from, conn);
        eprintln!("node: connected peer={from} inbound=true");
        Ok(())
    }

    fn handle_connected(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), BoxError> {
        let decoded = {
            let conn = &self.connected[&from];
            conn.decode(packet)
        };
        let Ok(msg) = decoded else {
            return Ok(());
        };
        let payload_kind = match &msg.payload {
            SymmetricMessagePayload::Ping { .. } => "ping",
            SymmetricMessagePayload::Pong { .. } => "pong",
            SymmetricMessagePayload::ShortMessage { .. } => "short_message",
            SymmetricMessagePayload::AckConnection { .. }
            | SymmetricMessagePayload::AckConnectionV2 { .. } => "ack",
            SymmetricMessagePayload::NoOp => "noop",
            _ => "other",
        };
        let conn = self.connected.get_mut(&from).unwrap();
        conn.note_received(msg.packet_id, now);
        match msg.payload {
            SymmetricMessagePayload::Ping { sequence } => {
                conn.send(
                    &self.socket,
                    from,
                    SymmetricMessagePayload::Pong { sequence },
                )?;
            }
            SymmetricMessagePayload::Pong { .. } => {}
            SymmetricMessagePayload::ShortMessage { payload } => {
                eprintln!(
                    "node: short_message from={from} bytes={} (not handled yet)",
                    payload.len()
                );
            }
            _ => {
                if payload_kind == "other" {
                    eprintln!("node: unhandled packet from={from}");
                }
            }
        }
        Ok(())
    }

    fn tick(&mut self, now: Instant) {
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
            self.remote_failed(&hex::encode(pubkey), now);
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
                self.remote_failed(&hex::encode(pubkey), now);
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
            if let Some(pubkey) = pubkey {
                self.remote_failed(&hex::encode(pubkey), now);
            }
        }

        self.dial_known_peers(now);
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
            let mut local_in_key = [0u8; 16];
            getrandom(&mut local_in_key);
            let Ok(intro) = build_intro(&PublicKey::from(remote_pubkey), &local_in_key) else {
                continue;
            };
            eprintln!("node: dialing peer={}", record.addr);
            self.outbound.insert(
                record.addr,
                Outbound {
                    remote_pubkey,
                    local_in_key,
                    intro,
                    next_send: now,
                    deadline: now + HANDSHAKE_TIMEOUT,
                },
            );
        }
    }

    fn is_active(&self, addr: SocketAddr) -> bool {
        self.outbound.contains_key(&addr)
            || self.inbound.contains_key(&addr)
            || self.verifying.contains_key(&addr)
            || self.connected.contains_key(&addr)
    }

    fn remote_failed(&mut self, pubkey_hex: &str, now: Instant) {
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
            a.poll().unwrap();
            b.poll().unwrap();
            let now = Instant::now();
            a.tick(now);
            b.tick(now);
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
        let mut b = Node::open(&dir_b, "127.0.0.1:0".parse().unwrap(), Vec::new()).unwrap();
        let b_addr = b.socket.local_addr().unwrap();
        let b_pubkey = hex::encode(PublicKey::from(&b.secret).as_bytes());

        let mut a = Node::open(
            &dir_a,
            "127.0.0.1:0".parse().unwrap(),
            vec![(b_addr, PublicKey::from(&b.secret).to_bytes())],
        )
        .unwrap();
        let a_pubkey = hex::encode(PublicKey::from(&a.secret).as_bytes());
        pump_until(&mut a, &mut b, |a, b| {
            a.connected.contains_key(&b_addr) && !b.connected.is_empty()
        });
        assert!(
            fs::read_to_string(dir_a.join("peers.json"))
                .unwrap()
                .contains(&b_pubkey)
        );

        // A cold restart loses every live socket/key. A rebuilds the connection
        // from its saved identity and peer book, with no seed argument.
        drop(a);
        let mut a2 = Node::open(&dir_a, "127.0.0.1:0".parse().unwrap(), Vec::new()).unwrap();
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
