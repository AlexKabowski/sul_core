use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use bincode::Options;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme,
    StreamOwned,
};

use crate::antispam::Hash32;
#[cfg(test)]
use crate::chain_engine::compute_block_merkle_root;
use crate::chain_engine::{
    hybrid_tx_digest, Block, ChainEngine, ChainEngineError, StoredBlockInfo, MAX_BLOCK_TXS,
};
use crate::chain_state::{HybridChainError, HybridTx};
use crate::params::{
    DIFFICULTY_RETARGET_WINDOW_BLOCKS, MAX_SYNC_BLOCKS_PER_MESSAGE, MAX_SYNC_BLOCKS_PER_SESSION,
    MAX_SYNC_ITERATIONS_PER_SESSION, MEDIAN_TIME_PAST_BLOCKS,
};
use crate::persistence::{DiskStore, PersistenceError};
use crate::pow_randomx::{
    retarget_difficulty_with_window, BlockHeader, ChainWork, Hash256, RandomXHasher,
};
use crate::privacy::verify_confidential_tx_against_outputs;

pub type PeerId = String;

pub const DEFAULT_TCP_TIMEOUT_MS: u64 = 2_000;
pub const MAX_PEER_PENALTY: u32 = 100;
pub const PENALTY_INVALID_FRAME: u32 = 100;
pub const PENALTY_VERSION_MISMATCH: u32 = 50;
pub const PENALTY_PROTOCOL_VIOLATION: u32 = 20;
pub const PENALTY_INVALID_DATA: u32 = 35;
pub const PROTOCOL_VERSION: u32 = 4;

pub const MAX_BATCH_BLOCKS: usize = MAX_SYNC_BLOCKS_PER_MESSAGE;
pub const MAX_PEERS: usize = 64;
pub const MAX_PENDING_BLOCKS: usize = 128;
pub const MAX_SEEN_TX_DIGESTS: usize = 8_192;
pub const MAX_ENCODED_MESSAGE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_PEER_MSGS_PER_WINDOW: usize = 64;
pub const RATE_LIMIT_WINDOW_MS: u64 = 1_000;
pub const MAX_GLOBAL_MSGS_PER_TICK: usize = 256;
pub const MAX_OUTBOUND_QUEUE_PER_PEER: usize = 128;
pub const PENALTY_RATE_LIMIT: u32 = 20;
const MESSAGE_MAGIC: &[u8; 8] = b"SULP2P04";
const FRAME_HEADER_SIZE: usize = 8 + 4 + 8;
const CHECKSUM_SIZE: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRateLimiter {
    pub max_per_window: usize,
    pub window: Duration,
    pub window_start: Instant,
    pub count: usize,
}

impl PeerRateLimiter {
    pub fn new(max_per_window: usize, window: Duration, now: Instant) -> Self {
        Self {
            max_per_window: max_per_window.max(1),
            window: window.max(Duration::from_millis(1)),
            window_start: now,
            count: 0,
        }
    }

    /// Returns `true` if the message is allowed within the current window, or `false` if rate-limited.
    pub fn allow_at(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.window_start) >= self.window {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= self.max_per_window {
            return false;
        }
        self.count += 1;
        true
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PeerReputation {
    pub score: u32,
    pub banned_until: Option<Instant>,
}

impl PeerReputation {
    pub fn is_banned(&self, now: Instant) -> bool {
        self.banned_until.is_some_and(|until| now < until)
    }

    pub fn penalize(&mut self, points: u32, ban_duration: Duration, now: Instant) -> bool {
        self.score = self.score.saturating_add(points);
        if self.score >= MAX_PEER_PENALTY {
            self.banned_until = Some(now + ban_duration);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
impl Transport for InMemoryMesh {
    fn send(&mut self, from: &str, to: &str, message: P2pMessage) -> Result<(), P2pError> {
        if !self.inboxes.contains_key(from) {
            return Err(P2pError::Transport(format!("unregistered sender: {from}")));
        }
        let encoded = encode_message(&message)?;
        let decoded = decode_message(&encoded)?;
        let inbox = self
            .inboxes
            .get_mut(to)
            .ok_or_else(|| P2pError::Transport(format!("unregistered recipient: {to}")))?;
        inbox.push_back((from.to_string(), decoded));
        Ok(())
    }

    fn receive(&mut self, recipient: &str) -> Option<(PeerId, P2pMessage)> {
        self.inboxes
            .get_mut(recipient)
            .and_then(VecDeque::pop_front)
    }
}

/// Writes a versioned, BLAKE3-checksummed frame to a byte stream.
pub fn write_framed_message<W: Write>(
    writer: &mut W,
    message: &P2pMessage,
) -> Result<(), P2pError> {
    let frame = encode_message(message)?;
    writer
        .write_all(&frame)
        .map_err(|err| P2pError::Transport(format!("failed to write frame: {err}")))?;
    writer
        .flush()
        .map_err(|err| P2pError::Transport(format!("failed to flush frame: {err}")))?;
    Ok(())
}

/// Reads and validates a framed message with strict size bounds before allocation.
pub fn read_framed_message<R: Read>(reader: &mut R) -> Result<P2pMessage, P2pError> {
    let mut header = [0u8; FRAME_HEADER_SIZE];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(P2pError::Transport("peer closed connection".into()));
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::TimedOut
                || err.kind() == std::io::ErrorKind::WouldBlock =>
        {
            return Err(P2pError::Transport("socket read timed out".into()));
        }
        Err(err) => {
            return Err(P2pError::Transport(format!(
                "failed to read frame header: {err}"
            )));
        }
    }

    if &header[..8] != MESSAGE_MAGIC {
        return Err(P2pError::InvalidMessage("invalid frame header"));
    }

    let version = u32::from_le_bytes(header[8..12].try_into().expect("fixed version size"));
    if version != PROTOCOL_VERSION {
        return Err(P2pError::ProtocolVersionMismatch(version));
    }

    let payload_len = u64::from_le_bytes(header[12..20].try_into().expect("fixed length size"));
    if payload_len > MAX_ENCODED_MESSAGE_BYTES {
        return Err(P2pError::MessageTooLarge {
            actual: payload_len as usize,
            max: MAX_ENCODED_MESSAGE_BYTES as usize,
        });
    }

    let payload_len_usize =
        usize::try_from(payload_len).map_err(|_| P2pError::MessageTooLarge {
            actual: usize::MAX,
            max: MAX_ENCODED_MESSAGE_BYTES as usize,
        })?;

    let mut payload = vec![0u8; payload_len_usize];
    reader
        .read_exact(&mut payload)
        .map_err(|err| P2pError::Transport(format!("failed to read payload: {err}")))?;

    let mut checksum = [0u8; CHECKSUM_SIZE];
    reader
        .read_exact(&mut checksum)
        .map_err(|err| P2pError::Transport(format!("failed to read checksum: {err}")))?;

    let mut full_frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_len_usize + CHECKSUM_SIZE);
    full_frame.extend_from_slice(&header);
    full_frame.extend_from_slice(&payload);
    full_frame.extend_from_slice(&checksum);

    decode_message(&full_frame)
}

fn read_available_frame<R: Read>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> Result<Option<P2pMessage>, P2pError> {
    loop {
        let frame_len = if buffer.len() < FRAME_HEADER_SIZE {
            FRAME_HEADER_SIZE
        } else {
            if &buffer[..8] != MESSAGE_MAGIC {
                return Err(P2pError::InvalidMessage("invalid frame header"));
            }
            let version = u32::from_le_bytes(buffer[8..12].try_into().expect("fixed version size"));
            if version != PROTOCOL_VERSION {
                return Err(P2pError::ProtocolVersionMismatch(version));
            }
            let payload_len =
                u64::from_le_bytes(buffer[12..20].try_into().expect("fixed length size"));
            if payload_len > MAX_ENCODED_MESSAGE_BYTES {
                return Err(P2pError::MessageTooLarge {
                    actual: usize::try_from(payload_len).unwrap_or(usize::MAX),
                    max: MAX_ENCODED_MESSAGE_BYTES as usize,
                });
            }
            FRAME_HEADER_SIZE + payload_len as usize + CHECKSUM_SIZE
        };
        if buffer.len() == frame_len {
            let result = decode_message(buffer);
            buffer.clear();
            return result.map(Some);
        }
        let mut chunk = [0u8; 8192];
        let to_read = chunk.len().min(frame_len - buffer.len());
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => return Err(P2pError::Transport("peer closed connection".into())),
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(P2pError::Transport(format!(
                    "failed to read frame: {error}"
                )));
            }
        }
    }
}

pub enum TlsSession {
    Client(StreamOwned<rustls::ClientConnection, TcpStream>),
    Server(StreamOwned<rustls::ServerConnection, TcpStream>),
}

impl TlsSession {
    pub fn peer_certificate_fingerprint(&self) -> Option<Hash32> {
        let certs = match self {
            Self::Client(stream) => stream.conn.peer_certificates(),
            Self::Server(stream) => stream.conn.peer_certificates(),
        }?;
        certs
            .first()
            .map(|cert| certificate_fingerprint(cert.as_ref()))
    }
}

impl Read for TlsSession {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Client(stream) => stream.read(buf),
            Self::Server(stream) => stream.read(buf),
        }
    }
}

impl Write for TlsSession {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Client(stream) => stream.write(buf),
            Self::Server(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Client(stream) => stream.flush(),
            Self::Server(stream) => stream.flush(),
        }
    }
}

fn complete_tls_handshake(session: &mut TlsSession) -> std::io::Result<()> {
    loop {
        let is_handshaking = match session {
            TlsSession::Client(stream) => {
                if stream.conn.is_handshaking() {
                    stream.conn.complete_io(&mut stream.sock)?;
                    true
                } else {
                    false
                }
            }
            TlsSession::Server(stream) => {
                if stream.conn.is_handshaking() {
                    stream.conn.complete_io(&mut stream.sock)?;
                    true
                } else {
                    false
                }
            }
        };
        if !is_handshaking {
            return Ok(());
        }
    }
}

/// TCP transport adapter with configurable read/write timeouts and peer ban tracking.
type OutgoingResult = (PeerId, Result<(TlsSession, Hash32), P2pError>);

pub struct TcpPeerTransport {
    listener: Option<TcpListener>,
    connections: HashMap<PeerId, TlsSession>,
    pending_incoming: HashMap<SocketAddr, (TlsSession, Instant)>,
    addresses: HashMap<PeerId, SocketAddr>,
    reputations: HashMap<PeerId, PeerReputation>,
    outbound_queues: HashMap<PeerId, VecDeque<P2pMessage>>,
    rate_limiters: HashMap<PeerId, PeerRateLimiter>,
    rate_limited_drops: usize,
    backpressure_drops: usize,
    timeout: Duration,
    ban_duration: Duration,
    authenticated_peers: HashSet<PeerId>,
    tls_identity: NodeTlsIdentity,
    peer_fingerprints: HashMap<PeerId, Hash32>,
    pinned_fingerprints: HashMap<PeerId, Hash32>,
    inbound_buffers: HashMap<PeerId, Vec<u8>>,
    outbound_peers: HashSet<PeerId>,
    pending_outgoing: HashSet<PeerId>,
    outgoing_sender: mpsc::Sender<OutgoingResult>,
    outgoing_receiver: mpsc::Receiver<OutgoingResult>,
}

impl TcpPeerTransport {
    pub fn bind(addr: SocketAddr, timeout_ms: u64) -> Result<Self, P2pError> {
        let listener = TcpListener::bind(addr)
            .map_err(|err| P2pError::Transport(format!("failed to bind TCP listener: {err}")))?;
        listener.set_nonblocking(true).map_err(|err| {
            P2pError::Transport(format!("failed to set nonblocking listener: {err}"))
        })?;
        let tls_identity = NodeTlsIdentity::generate("sul-node")?;
        let (outgoing_sender, outgoing_receiver) = mpsc::channel();
        Ok(Self {
            listener: Some(listener),
            connections: HashMap::new(),
            pending_incoming: HashMap::new(),
            addresses: HashMap::new(),
            reputations: HashMap::new(),
            outbound_queues: HashMap::new(),
            rate_limiters: HashMap::new(),
            rate_limited_drops: 0,
            backpressure_drops: 0,
            timeout: Duration::from_millis(timeout_ms.max(1)),
            ban_duration: Duration::from_secs(300),
            authenticated_peers: HashSet::new(),
            tls_identity,
            peer_fingerprints: HashMap::new(),
            pinned_fingerprints: HashMap::new(),
            inbound_buffers: HashMap::new(),
            outbound_peers: HashSet::new(),
            pending_outgoing: HashSet::new(),
            outgoing_sender,
            outgoing_receiver,
        })
    }

    pub fn tls_fingerprint(&self) -> Hash32 {
        self.tls_identity.fingerprint
    }

    pub fn pin_peer_fingerprint(&mut self, peer_id: impl Into<PeerId>, fingerprint: Hash32) {
        self.pinned_fingerprints.insert(peer_id.into(), fingerprint);
    }

    pub fn local_addr(&self) -> Result<SocketAddr, P2pError> {
        self.listener
            .as_ref()
            .ok_or_else(|| P2pError::Transport("listener not available".into()))?
            .local_addr()
            .map_err(|err| P2pError::Transport(format!("failed to read local addr: {err}")))
    }

    pub fn connected_peers(&self) -> Vec<PeerId> {
        self.connections.keys().cloned().collect()
    }

    pub fn is_connected(&self, peer_id: &str) -> bool {
        self.connections.contains_key(peer_id)
    }

    pub fn is_connecting(&self, peer_id: &str) -> bool {
        self.pending_outgoing.contains(peer_id)
    }

    fn configure_stream(stream: &TcpStream, timeout: Duration) -> Result<(), P2pError> {
        stream.set_nonblocking(false).map_err(|err| {
            P2pError::Transport(format!("failed to set blocking TCP stream: {err}"))
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| P2pError::Transport(format!("failed to set read timeout: {err}")))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| P2pError::Transport(format!("failed to set write timeout: {err}")))?;
        Ok(())
    }

    pub fn connect_peer(
        &mut self,
        peer_id: impl Into<PeerId>,
        addr: SocketAddr,
    ) -> Result<(), P2pError> {
        self.connect_peer_with_fingerprint(peer_id, addr, None)
    }

    pub fn connect_peer_with_fingerprint(
        &mut self,
        peer_id: impl Into<PeerId>,
        addr: SocketAddr,
        expected_fingerprint: Option<Hash32>,
    ) -> Result<(), P2pError> {
        let id = peer_id.into();
        let now = Instant::now();
        if self
            .reputations
            .get(&id)
            .is_some_and(|rep| rep.is_banned(now))
        {
            return Err(P2pError::Transport(format!(
                "peer is temporarily banned: {id}"
            )));
        }
        self.addresses.insert(id.clone(), addr);
        if let Some(expected) = expected_fingerprint {
            if self
                .pinned_fingerprints
                .get(&id)
                .is_some_and(|pin| pin != &expected)
            {
                return Err(P2pError::PeerIdentityMismatch);
            }
            self.pinned_fingerprints.insert(id.clone(), expected);
        }
        let expected_fingerprint = self.pinned_fingerprints.get(&id).copied();
        let config = self.tls_identity.client_config(expected_fingerprint)?;
        let (session, fingerprint) = Self::establish_outgoing(addr, self.timeout, config)?;
        self.inbound_buffers.remove(&id);
        self.outbound_peers.insert(id.clone());
        self.peer_fingerprints.insert(id.clone(), fingerprint);
        self.connections.insert(id, session);
        Ok(())
    }

    fn establish_outgoing(
        addr: SocketAddr,
        timeout: Duration,
        config: Arc<ClientConfig>,
    ) -> Result<(TlsSession, Hash32), P2pError> {
        let stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|err| P2pError::Transport(format!("failed to connect to {addr}: {err}")))?;
        Self::configure_stream(&stream, timeout)?;
        let server_name = ServerName::try_from("localhost")
            .map_err(|err| P2pError::Transport(format!("invalid TLS server name: {err}")))?;
        let connection = rustls::ClientConnection::new(config, server_name)
            .map_err(|err| P2pError::Transport(format!("failed to create TLS client: {err}")))?;
        let mut session = TlsSession::Client(StreamOwned::new(connection, stream));
        complete_tls_handshake(&mut session)
            .map_err(|err| P2pError::Transport(format!("TLS client handshake failed: {err}")))?;
        let fingerprint = session
            .peer_certificate_fingerprint()
            .ok_or(P2pError::PeerIdentityMismatch)?;
        match &session {
            TlsSession::Client(stream) => stream.sock.set_nonblocking(true),
            TlsSession::Server(stream) => stream.sock.set_nonblocking(true),
        }
        .map_err(|err| {
            P2pError::Transport(format!("failed to set nonblocking TCP stream: {err}"))
        })?;
        Ok((session, fingerprint))
    }

    pub fn start_connect_peer(
        &mut self,
        peer_id: impl Into<PeerId>,
        addr: SocketAddr,
    ) -> Result<(), P2pError> {
        let id = peer_id.into();
        if self.is_connected(&id) || self.is_connecting(&id) {
            return Err(P2pError::Transport(format!(
                "peer already connected or connecting: {id}"
            )));
        }
        if self.connections.len() + self.pending_incoming.len() + self.pending_outgoing.len()
            >= MAX_PEERS
        {
            return Err(P2pError::PeerLimitReached);
        }
        if self
            .reputations
            .get(&id)
            .is_some_and(|rep| rep.is_banned(Instant::now()))
        {
            return Err(P2pError::Transport(format!("peer is banned: {id}")));
        }
        let expected = self
            .pinned_fingerprints
            .get(&id)
            .copied()
            .or_else(|| self.peer_fingerprints.get(&id).copied());
        let config = self.tls_identity.client_config(expected)?;
        let sender = self.outgoing_sender.clone();
        let timeout = self.timeout;
        let worker_id = id.clone();
        std::thread::Builder::new()
            .name("p2p-connect".into())
            .spawn(move || {
                let result = Self::establish_outgoing(addr, timeout, config);
                let _ = sender.send((worker_id, result));
            })
            .map_err(|error| {
                P2pError::Transport(format!("failed to start peer connection: {error}"))
            })?;
        self.addresses.insert(id.clone(), addr);
        self.pending_outgoing.insert(id);
        Ok(())
    }

    pub fn poll_outgoing_connections(&mut self) -> Vec<(PeerId, Result<(), P2pError>)> {
        let mut completed = Vec::new();
        while let Ok((id, result)) = self.outgoing_receiver.try_recv() {
            self.pending_outgoing.remove(&id);
            let result = result.and_then(|(session, fingerprint)| {
                if self.connections.contains_key(&id)
                    || self
                        .reputations
                        .get(&id)
                        .is_some_and(|rep| rep.is_banned(Instant::now()))
                    || self
                        .pinned_fingerprints
                        .get(&id)
                        .is_some_and(|pin| pin != &fingerprint)
                {
                    return Err(P2pError::PeerIdentityMismatch);
                }
                self.inbound_buffers.remove(&id);
                self.outbound_peers.insert(id.clone());
                self.peer_fingerprints.insert(id.clone(), fingerprint);
                self.connections.insert(id.clone(), session);
                Ok(())
            });
            completed.push((id, result));
        }
        completed
    }

    pub fn accept_incoming(&mut self) -> Result<usize, P2pError> {
        let Some(listener) = self.listener.as_ref() else {
            return Ok(0);
        };
        let server_config = self.tls_identity.server_config()?;
        let mut accepted = 0;
        loop {
            match listener.accept() {
                Ok((stream, addr)) => {
                    if self.connections.len()
                        + self.pending_incoming.len()
                        + self.pending_outgoing.len()
                        >= MAX_PEERS
                    {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        continue;
                    }
                    if let Err(error) = stream.set_nonblocking(true) {
                        eprintln!("Failed to configure TLS peer {addr}: {error}");
                        continue;
                    }
                    let connection =
                        rustls::ServerConnection::new(server_config.clone()).map_err(|err| {
                            P2pError::Transport(format!("failed to create TLS server: {err}"))
                        })?;
                    let session = TlsSession::Server(StreamOwned::new(connection, stream));
                    self.pending_incoming
                        .insert(addr, (session, Instant::now()));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(err) => {
                    return Err(P2pError::Transport(format!("accept failed: {err}")));
                }
            }
        }
        let pending: Vec<_> = self.pending_incoming.keys().copied().collect();
        for addr in pending {
            let (session, started) = self.pending_incoming.get_mut(&addr).expect("pending peer");
            let result = if started.elapsed() >= self.timeout {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TLS handshake timed out",
                ))
            } else {
                match session {
                    TlsSession::Server(stream) if stream.conn.is_handshaking() => stream
                        .conn
                        .complete_io(&mut stream.sock)
                        .map(|_| !stream.conn.is_handshaking()),
                    _ => Ok(true),
                }
            };
            match result {
                Ok(false) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) && started.elapsed() < self.timeout => {}
                Err(error) => {
                    eprintln!("TLS handshake failed for {addr}: {error}");
                    self.pending_incoming.remove(&addr);
                }
                Ok(true) => {
                    let (session, _) = self.pending_incoming.remove(&addr).expect("pending peer");
                    let Some(fingerprint) = session.peer_certificate_fingerprint() else {
                        eprintln!("TLS peer {addr} did not present a certificate");
                        continue;
                    };
                    let peer_id = addr.to_string();
                    self.addresses.insert(peer_id.clone(), addr);
                    self.peer_fingerprints.insert(peer_id.clone(), fingerprint);
                    self.connections.insert(peer_id, session);
                    accepted += 1;
                }
            }
        }
        Ok(accepted)
    }

    pub fn record_violation(&mut self, peer_id: &str, points: u32) -> bool {
        let now = Instant::now();
        let rep = self.reputations.entry(peer_id.to_string()).or_default();
        let banned = rep.penalize(points, self.ban_duration, now);
        if banned {
            self.connections.remove(peer_id);
            self.authenticated_peers.remove(peer_id);
            self.inbound_buffers.remove(peer_id);
            self.outbound_peers.remove(peer_id);
        }
        banned
    }

    pub fn reconnect_peer(&mut self, peer_id: &str) -> Result<(), P2pError> {
        let now = Instant::now();
        if self
            .reputations
            .get(peer_id)
            .is_some_and(|rep| rep.is_banned(now))
        {
            return Err(P2pError::Transport(format!("peer is banned: {peer_id}")));
        }
        let addr = *self
            .addresses
            .get(peer_id)
            .ok_or_else(|| P2pError::Transport(format!("no known address for peer {peer_id}")))?;
        let expected_fingerprint = self
            .pinned_fingerprints
            .get(peer_id)
            .copied()
            .or_else(|| self.peer_fingerprints.get(peer_id).copied());
        self.connect_peer_with_fingerprint(peer_id.to_string(), addr, expected_fingerprint)
    }

    pub fn receive_framed(&mut self, peer_id: &str) -> Result<Option<P2pMessage>, P2pError> {
        let now = Instant::now();
        if self
            .reputations
            .get(peer_id)
            .is_some_and(|rep| rep.is_banned(now))
        {
            return Err(P2pError::Transport(format!("peer is banned: {peer_id}")));
        }
        let (peer_fingerprint, result) = {
            let Some(session) = self.connections.get_mut(peer_id) else {
                return Ok(None);
            };
            (
                session.peer_certificate_fingerprint(),
                read_available_frame(
                    session,
                    self.inbound_buffers.entry(peer_id.to_string()).or_default(),
                ),
            )
        };
        let msg = match result {
            Ok(Some(msg)) => msg,
            Ok(None) => return Ok(None),
            Err(err @ P2pError::ProtocolVersionMismatch(_)) => {
                self.record_violation(peer_id, PENALTY_VERSION_MISMATCH);
                self.connections.remove(peer_id);
                self.inbound_buffers.remove(peer_id);
                self.authenticated_peers.remove(peer_id);
                self.outbound_peers.remove(peer_id);
                return Err(err);
            }
            Err(err @ P2pError::InvalidMessage(_))
            | Err(err @ P2pError::MessageTooLarge { .. }) => {
                self.record_violation(peer_id, PENALTY_INVALID_FRAME);
                return Err(err);
            }
            Err(err) => {
                self.connections.remove(peer_id);
                self.authenticated_peers.remove(peer_id);
                self.inbound_buffers.remove(peer_id);
                self.outbound_peers.remove(peer_id);
                return Err(err);
            }
        };

        let is_already_authenticated = self.authenticated_peers.contains(peer_id);

        match &msg {
            P2pMessage::Hello {
                peer_id: identity,
                tls_fingerprint,
                ..
            } => {
                if identity.trim().is_empty()
                    || peer_fingerprint != Some(*tls_fingerprint)
                    || self.peer_fingerprints.get(peer_id) != Some(tls_fingerprint)
                    || self
                        .pinned_fingerprints
                        .get(identity)
                        .is_some_and(|expected| expected != tls_fingerprint)
                    || (self.outbound_peers.contains(peer_id) && identity != peer_id)
                {
                    self.record_violation(peer_id, PENALTY_PROTOCOL_VIOLATION);
                    self.connections.remove(peer_id);
                    self.authenticated_peers.remove(peer_id);
                    self.inbound_buffers.remove(peer_id);
                    self.outbound_peers.remove(peer_id);
                    return Err(P2pError::PeerIdentityMismatch);
                }
                if identity != peer_id {
                    if self.connections.contains_key(identity)
                        || self.authenticated_peers.contains(identity)
                        || self.peer_fingerprints.contains_key(identity)
                    {
                        self.record_violation(peer_id, PENALTY_PROTOCOL_VIOLATION);
                        self.connections.remove(peer_id);
                        self.authenticated_peers.remove(peer_id);
                        return Err(P2pError::PeerIdentityMismatch);
                    }
                    if let Some(connection) = self.connections.remove(peer_id) {
                        self.connections.insert(identity.clone(), connection);
                    }
                    if let Some(address) = self.addresses.remove(peer_id) {
                        self.addresses.insert(identity.clone(), address);
                    }
                    if let Some(fingerprint) = self.peer_fingerprints.remove(peer_id) {
                        self.peer_fingerprints.insert(identity.clone(), fingerprint);
                    }
                    if let Some(buffer) = self.inbound_buffers.remove(peer_id) {
                        self.inbound_buffers.insert(identity.clone(), buffer);
                    }
                    self.authenticated_peers.remove(peer_id);
                }
                self.authenticated_peers.insert(identity.clone());
            }
            _ if !is_already_authenticated => {
                self.record_violation(peer_id, PENALTY_PROTOCOL_VIOLATION);
                self.connections.remove(peer_id);
                return Err(P2pError::PeerIdentityMismatch);
            }
            _ => {}
        }

        Ok(Some(msg))
    }

    pub fn send_framed(&mut self, peer_id: &str, message: &P2pMessage) -> Result<(), P2pError> {
        let now = Instant::now();
        if self
            .reputations
            .get(peer_id)
            .is_some_and(|rep| rep.is_banned(now))
        {
            return Err(P2pError::Transport(format!("peer is banned: {peer_id}")));
        }
        let result = {
            let session = self.connections.get_mut(peer_id).ok_or_else(|| {
                P2pError::Transport(format!("no active TCP stream for {peer_id}"))
            })?;
            write_framed_message(session, message)
        };
        if let Err(err) = result {
            self.connections.remove(peer_id);
            self.authenticated_peers.remove(peer_id);
            self.inbound_buffers.remove(peer_id);
            self.outbound_peers.remove(peer_id);
            return Err(err);
        }
        Ok(())
    }
    pub fn check_and_record_rate_limit(&mut self, peer_id: &str) -> bool {
        let now = Instant::now();
        let limiter = self
            .rate_limiters
            .entry(peer_id.to_string())
            .or_insert_with(|| {
                PeerRateLimiter::new(
                    MAX_PEER_MSGS_PER_WINDOW,
                    Duration::from_millis(RATE_LIMIT_WINDOW_MS),
                    now,
                )
            });
        if limiter.allow_at(now) {
            true
        } else {
            self.rate_limited_drops = self.rate_limited_drops.saturating_add(1);
            false
        }
    }

    /// Enqueues an outbound message respecting per-peer backpressure capacity.
    /// Returns `Ok(true)` if queued, `Ok(false)` if dropped due to backpressure.
    pub fn enqueue_outbound(
        &mut self,
        peer_id: &str,
        message: P2pMessage,
    ) -> Result<bool, P2pError> {
        let now = Instant::now();
        if self
            .reputations
            .get(peer_id)
            .is_some_and(|rep| rep.is_banned(now))
        {
            return Err(P2pError::Transport(format!("peer is banned: {peer_id}")));
        }
        if !self.connections.contains_key(peer_id) {
            return Err(P2pError::Transport(format!(
                "no active TCP stream for {peer_id}"
            )));
        }
        let queue = self.outbound_queues.entry(peer_id.to_string()).or_default();
        if queue.len() >= MAX_OUTBOUND_QUEUE_PER_PEER {
            self.backpressure_drops = self.backpressure_drops.saturating_add(1);
            return Ok(false);
        }
        queue.push_back(message);
        Ok(true)
    }

    /// Flushes queued outbound messages for a peer, isolating timeouts/errors to that peer.
    pub fn flush_outbound(&mut self, peer_id: &str) -> Result<usize, P2pError> {
        let mut flushed = 0;
        while let Some(msg) = self
            .outbound_queues
            .get_mut(peer_id)
            .and_then(VecDeque::pop_front)
        {
            self.send_framed(peer_id, &msg)?;
            flushed += 1;
        }
        Ok(flushed)
    }

    pub fn active_crypto_suite(&self) -> CryptoSuite {
        CryptoSuite::Blake3V1
    }

    pub fn rate_limited_drops(&self) -> usize {
        self.rate_limited_drops
    }

    pub fn backpressure_drops(&self) -> usize {
        self.backpressure_drops
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: PeerId,
    pub tip_height: u64,
    pub tip_hash: Option<Hash256>,
    pub tip_work: ChainWork,
}

/// P2P announcement committed to the block header and validated against its contents.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HeaderAnnouncement {
    pub hash: Hash256,
    pub header: BlockHeader,
    pub occupancy_ppm: u128,
}

/// Version-framed wire messages exchanged by SUL peers.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum P2pMessage {
    Hello {
        network_id: Hash256,
        genesis_hash: Hash256,
        peer_id: PeerId,
        tls_fingerprint: Hash32,
        auth_proof: Hash32,
        crypto_suite: u16,
    },
    Status {
        tip_height: u64,
        tip_hash: Option<Hash256>,
        tip_work: ChainWork,
    },
    GetHeaders {
        locator: Vec<Hash256>,
    },
    Headers {
        entries: Vec<HeaderAnnouncement>,
    },
    GetBlocksByHash {
        hashes: Vec<Hash256>,
    },
    BlockData {
        block: Block,
        occupancy_ppm: u128,
    },
    AnnounceTx(HybridTx),
    Ping(u64),
    Pong(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P2pError {
    NetworkMismatch,
    GenesisMismatch,
    ProtocolVersionMismatch(u32),
    UnknownPeer(PeerId),
    PeerLimitReached,
    PeerIdentityMismatch,
    BatchTooLarge {
        actual: usize,
        max: usize,
    },
    MessageTooLarge {
        actual: usize,
        max: usize,
    },
    SyncLimitExceeded {
        max_blocks: usize,
        max_iterations: usize,
    },
    InvalidMessage(&'static str),
    InvalidTransaction(ChainEngineError),
    Chain(ChainEngineError),
    Persistence(String),
    Transport(String),
}

impl fmt::Display for P2pError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkMismatch => write!(formatter, "peer uses an incompatible network"),
            Self::GenesisMismatch => write!(formatter, "peer has an incompatible genesis block"),
            Self::ProtocolVersionMismatch(version) => {
                write!(formatter, "unsupported P2P protocol version: {version}")
            }
            Self::UnknownPeer(peer) => write!(formatter, "unknown or unhandshaked peer: {peer}"),
            Self::PeerLimitReached => write!(formatter, "peer limit reached"),
            Self::PeerIdentityMismatch => write!(formatter, "peer identity does not match sender"),
            Self::BatchTooLarge { actual, max } => {
                write!(formatter, "batch exceeds limit: {actual} > {max}")
            }
            Self::MessageTooLarge { actual, max } => {
                write!(formatter, "message exceeds limit: {actual} > {max}")
            }
            Self::SyncLimitExceeded {
                max_blocks,
                max_iterations,
            } => write!(
                formatter,
                "sync session limit exceeded ({max_blocks} blocks, {max_iterations} iterations)"
            ),
            Self::InvalidMessage(message) => write!(formatter, "invalid P2P message: {message}"),
            Self::InvalidTransaction(error) => {
                write!(formatter, "peer announced an invalid transaction: {error}")
            }
            Self::Chain(error) => write!(formatter, "chain rejected peer data: {error}"),
            Self::Persistence(error) => write!(formatter, "persistence failed: {error}"),
            Self::Transport(error) => write!(formatter, "transport failed: {error}"),
        }
    }
}

impl std::error::Error for P2pError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundPacket {
    pub to: PeerId,
    pub message: P2pMessage,
}

#[derive(Debug, Clone)]
struct PendingBlock {
    announcement: HeaderAnnouncement,
    block: Block,
    provider: PeerId,
}

#[derive(Debug, Default)]
pub struct SyncEngine {
    requested_headers: HashSet<PeerId>,
    peer_locators: HashMap<PeerId, Hash256>,
    sessions: HashMap<PeerId, SyncSession>,
    requested_blocks: HashMap<Hash256, (PeerId, HeaderAnnouncement)>,
    pending_blocks: HashMap<Hash256, PendingBlock>,
}

#[derive(Debug, Clone)]
struct SyncSession {
    tip_hash: Option<Hash256>,
    header_batches: usize,
    headers_received: usize,
    headers_complete: bool,
    staged_hashes: Vec<Hash256>,
}

#[derive(Debug, Default)]
pub struct PeerManager {
    peers: HashMap<PeerId, PeerInfo>,
}

impl PeerManager {
    pub fn get(&self, peer_id: &str) -> Option<&PeerInfo> {
        self.peers.get(peer_id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &PeerInfo> {
        self.peers.values()
    }

    fn insert(&mut self, peer: PeerInfo) -> Result<(), P2pError> {
        if !self.peers.contains_key(&peer.id) && self.peers.len() >= MAX_PEERS {
            return Err(P2pError::PeerLimitReached);
        }
        self.peers.insert(peer.id.clone(), peer);
        Ok(())
    }
}

/// Coordinates peer identity, message handling, bounded sync state, and optional persistence.
pub struct P2pNode {
    pub peer_id: PeerId,
    pub network_id: Hash256,
    pub genesis_hash: Hash256,
    pub tls_fingerprint: Hash32,
    peer_auth_key: [u8; 32],
    peer_auth_secret: [u8; 32],
    pinned_fingerprints: HashMap<PeerId, Hash32>,
    pub peers: PeerManager,
    pub sync: SyncEngine,
    seen_tx_digests: HashSet<Hash256>,
    seen_tx_order: VecDeque<Hash256>,
    store: Option<DiskStore>,
}

impl P2pNode {
    /// Creates a node bound to a network and expected genesis block hash.
    pub fn new(peer_id: impl Into<String>, network_id: Hash256, genesis_hash: Hash256) -> Self {
        let peer_id = peer_id.into();
        // Dedicated random node secret: never derived from public network data.
        // Peers only authenticate once a shared key is set via `with_peer_auth_key`.
        let mut secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
        let peer_auth_key = derive_peer_auth_key(&peer_id, &secret);
        Self {
            peer_id,
            network_id,
            genesis_hash,
            tls_fingerprint: [0; 32],
            peer_auth_key,
            peer_auth_secret: secret,
            pinned_fingerprints: HashMap::new(),
            peers: PeerManager::default(),
            sync: SyncEngine::default(),
            seen_tx_digests: HashSet::new(),
            seen_tx_order: VecDeque::new(),
            store: None,
        }
    }

    pub fn peer_summary(&self, peer_id: &str) -> Option<&PeerInfo> {
        self.peers.get(peer_id)
    }

    pub fn active_peer_count(&self) -> usize {
        self.peers.iter().count()
    }

    pub fn active_crypto_suite(&self) -> CryptoSuite {
        CryptoSuite::Blake3V1
    }

    pub fn prepare_header_request(
        &self,
        peer_id: &str,
        engine: &ChainEngine,
    ) -> Result<P2pMessage, P2pError> {
        let _ = self.peer(peer_id)?;
        let preferred = self.sync.peer_locators.get(peer_id).copied();
        Ok(P2pMessage::GetHeaders {
            locator: build_locator(engine, preferred),
        })
    }

    pub fn with_store(mut self, store: DiskStore) -> Self {
        self.store = Some(store);
        self
    }

    pub fn with_tls_fingerprint(mut self, tls_fingerprint: Hash32) -> Self {
        self.tls_fingerprint = tls_fingerprint;
        self
    }

    pub fn with_peer_auth_key(mut self, peer_auth_key: [u8; 32]) -> Self {
        self.peer_auth_key = derive_peer_auth_key(&self.peer_id, &peer_auth_key);
        self.peer_auth_secret = peer_auth_key;
        self
    }

    pub fn with_pinned_fingerprint(
        mut self,
        peer_id: impl Into<PeerId>,
        fingerprint: Hash32,
    ) -> Self {
        self.pinned_fingerprints.insert(peer_id.into(), fingerprint);
        self
    }

    pub fn hello(&self) -> P2pMessage {
        P2pMessage::Hello {
            network_id: self.network_id,
            genesis_hash: self.genesis_hash,
            peer_id: self.peer_id.clone(),
            tls_fingerprint: self.tls_fingerprint,
            auth_proof: compute_hello_proof_with_suite(
                self.active_crypto_suite(),
                &self.peer_auth_key,
                &self.network_id,
                &self.genesis_hash,
                &self.peer_id,
                &self.tls_fingerprint,
            ),
            crypto_suite: self.active_crypto_suite().as_code(),
        }
    }

    fn status(&self, engine: &ChainEngine) -> P2pMessage {
        P2pMessage::Status {
            tip_height: engine.tip_header().map_or(0, |header| header.height),
            tip_hash: engine.tip_hash(),
            tip_work: engine.current_tip_work(),
        }
    }

    pub fn announce_tx(&mut self, tx: HybridTx) -> P2pMessage {
        self.remember_tx(hybrid_tx_digest(&tx));
        P2pMessage::AnnounceTx(tx)
    }

    /// Builds status packets for all handshaked peers after a local chain update.
    pub fn announce_tip(&self, engine: &ChainEngine) -> Vec<OutboundPacket> {
        let message = self.status(engine);
        self.peers
            .iter()
            .map(|peer| OutboundPacket {
                to: peer.id.clone(),
                message: message.clone(),
            })
            .collect()
    }

    /// Validates and processes one peer message, returning packets to send.
    pub fn handle_message<H: RandomXHasher>(
        &mut self,
        from: &str,
        message: P2pMessage,
        engine: &mut ChainEngine,
        hasher: &H,
        _miner_id: &str,
    ) -> Result<Vec<OutboundPacket>, P2pError> {
        let mut outbound = Vec::new();
        match message {
            P2pMessage::Hello {
                network_id,
                genesis_hash,
                peer_id,
                tls_fingerprint,
                auth_proof,
                crypto_suite,
            } => {
                if network_id != self.network_id {
                    return Err(P2pError::NetworkMismatch);
                }
                if genesis_hash != self.genesis_hash {
                    return Err(P2pError::GenesisMismatch);
                }
                if peer_id != from || peer_id.is_empty() || peer_id == self.peer_id {
                    return Err(P2pError::PeerIdentityMismatch);
                }
                // With pinning configured, only pinned peers with a matching identity are accepted.
                if !self.pinned_fingerprints.is_empty()
                    && self.pinned_fingerprints.get(&peer_id) != Some(&tls_fingerprint)
                {
                    return Err(P2pError::PeerIdentityMismatch);
                }
                let Some(crypto_suite) = CryptoSuite::from_code(crypto_suite) else {
                    return Err(P2pError::PeerIdentityMismatch);
                };
                if !verify_hello_proof_with_suite(
                    crypto_suite,
                    &derive_peer_auth_key(&peer_id, &self.peer_auth_secret),
                    &network_id,
                    &genesis_hash,
                    &peer_id,
                    &tls_fingerprint,
                    &auth_proof,
                ) {
                    return Err(P2pError::PeerIdentityMismatch);
                }
                self.peers.insert(PeerInfo {
                    id: peer_id.clone(),
                    tip_height: 0,
                    tip_hash: None,
                    tip_work: ChainWork::ZERO,
                })?;
                outbound.push(OutboundPacket {
                    to: peer_id,
                    message: self.status(engine),
                });
            }
            P2pMessage::Status {
                tip_height,
                tip_hash,
                tip_work,
            } => {
                let peer = self.peer_mut(from)?;
                peer.tip_height = tip_height;
                peer.tip_hash = tip_hash;
                peer.tip_work = tip_work;
                if tip_work > engine.current_tip_work()
                    && self.sync.requested_headers.insert(from.to_string())
                {
                    self.sync.sessions.insert(
                        from.to_string(),
                        SyncSession {
                            tip_hash,
                            header_batches: 0,
                            headers_received: 0,
                            headers_complete: false,
                            staged_hashes: Vec::new(),
                        },
                    );
                    outbound.push(OutboundPacket {
                        to: from.to_string(),
                        message: self.prepare_header_request(from, engine)?,
                    });
                }
            }
            P2pMessage::GetHeaders { locator } => {
                self.peer(from)?;
                if locator.len() > MAX_BATCH_BLOCKS {
                    return Err(P2pError::BatchTooLarge {
                        actual: locator.len(),
                        max: MAX_BATCH_BLOCKS,
                    });
                }
                let entries = engine
                    .canonical_blocks_after(&locator, MAX_BATCH_BLOCKS)
                    .into_iter()
                    .map(header_announcement)
                    .collect();
                outbound.push(OutboundPacket {
                    to: from.to_string(),
                    message: P2pMessage::Headers { entries },
                });
            }
            P2pMessage::Headers { entries } => {
                let peer = self.peer(from)?.clone();
                if !self.sync.requested_headers.remove(from) {
                    return Err(P2pError::InvalidMessage(
                        "received headers without a matching request",
                    ));
                }
                if entries.len() > MAX_BATCH_BLOCKS {
                    self.abort_sync(from, engine);
                    return Err(P2pError::BatchTooLarge {
                        actual: entries.len(),
                        max: MAX_BATCH_BLOCKS,
                    });
                }
                let session = self
                    .sync
                    .sessions
                    .get_mut(from)
                    .ok_or(P2pError::InvalidMessage(
                        "header request has no active sync session",
                    ))?;
                session.header_batches += 1;
                session.headers_received += entries.len();
                if session.header_batches > MAX_SYNC_ITERATIONS_PER_SESSION
                    || session.headers_received > MAX_SYNC_BLOCKS_PER_SESSION
                {
                    self.abort_sync(from, engine);
                    return Err(P2pError::SyncLimitExceeded {
                        max_blocks: MAX_SYNC_BLOCKS_PER_SESSION,
                        max_iterations: MAX_SYNC_ITERATIONS_PER_SESSION,
                    });
                }
                if entries
                    .iter()
                    .any(|entry| entry.header.height == 0 && entry.hash != self.genesis_hash)
                {
                    self.abort_sync(from, engine);
                    return Err(P2pError::GenesisMismatch);
                }
                if let Err(error) = validate_header_batch(&entries, engine) {
                    self.abort_sync(from, engine);
                    return Err(error);
                }
                let reached_tip = entries
                    .last()
                    .is_some_and(|entry| Some(entry.hash) == self.sync.sessions[from].tip_hash);
                let headers_complete = entries.len() < MAX_BATCH_BLOCKS || reached_tip;
                if let Some(last) = entries.last() {
                    self.sync.peer_locators.insert(peer.id.clone(), last.hash);
                }
                let session = self
                    .sync
                    .sessions
                    .get_mut(from)
                    .expect("sync session exists");
                session.headers_complete = headers_complete;
                let mut requested = Vec::new();
                for entry in entries {
                    if !engine.has_block(&entry.hash)
                        && !self.sync.requested_blocks.contains_key(&entry.hash)
                    {
                        self.sync
                            .requested_blocks
                            .insert(entry.hash, (peer.id.clone(), entry.clone()));
                        requested.push(entry.hash);
                    }
                }
                for batch in requested.chunks(MAX_BATCH_BLOCKS) {
                    outbound.push(OutboundPacket {
                        to: peer.id.clone(),
                        message: P2pMessage::GetBlocksByHash {
                            hashes: batch.to_vec(),
                        },
                    });
                }
                if requested.is_empty() && !headers_complete {
                    self.request_more_headers(&peer.id, engine, &mut outbound)?;
                }
                let old_tip = engine.tip_hash();
                self.finish_sync_if_ready(&peer.id, engine, hasher, &mut outbound)?;
                if engine.tip_hash() != old_tip {
                    for other in self.peers.iter() {
                        if other.id != from {
                            outbound.push(OutboundPacket {
                                to: other.id.clone(),
                                message: self.status(engine),
                            });
                        }
                    }
                }
            }
            P2pMessage::GetBlocksByHash { hashes } => {
                self.peer(from)?;
                if hashes.len() > MAX_BATCH_BLOCKS {
                    return Err(P2pError::BatchTooLarge {
                        actual: hashes.len(),
                        max: MAX_BATCH_BLOCKS,
                    });
                }
                for hash in hashes {
                    if let Some(info) = engine.stored_block_info(&hash) {
                        outbound.push(OutboundPacket {
                            to: from.to_string(),
                            message: P2pMessage::BlockData {
                                block: info.block,
                                occupancy_ppm: info.occupancy_ppm,
                            },
                        });
                    }
                }
            }
            P2pMessage::BlockData {
                block,
                occupancy_ppm,
            } => {
                self.peer(from)?;
                let hash = block.header.structural_digest();
                let Some((provider, announcement)) = self.sync.requested_blocks.remove(&hash)
                else {
                    if engine.has_block(&hash) {
                        return Ok(outbound);
                    }
                    return Err(P2pError::InvalidMessage(
                        "received a block that was not requested",
                    ));
                };
                if block.txs.len() > MAX_BLOCK_TXS {
                    self.abort_sync(&provider, engine);
                    return Err(P2pError::Chain(ChainEngineError::TooManyTransactions {
                        actual: block.txs.len(),
                        max: MAX_BLOCK_TXS,
                    }));
                }
                if provider != from
                    || announcement.header != block.header
                    || announcement.hash != hash
                    || announcement.occupancy_ppm != occupancy_ppm
                {
                    self.abort_sync(&provider, engine);
                    return Err(P2pError::InvalidMessage(
                        "block does not match its requested header",
                    ));
                }
                if block.header.height == 0 && hash != self.genesis_hash {
                    self.abort_sync(&provider, engine);
                    return Err(P2pError::GenesisMismatch);
                }
                if self.sync.pending_blocks.len() >= MAX_PENDING_BLOCKS {
                    self.abort_sync(&provider, engine);
                    return Err(P2pError::BatchTooLarge {
                        actual: self.sync.pending_blocks.len() + 1,
                        max: MAX_PENDING_BLOCKS,
                    });
                }
                self.sync.pending_blocks.insert(
                    hash,
                    PendingBlock {
                        announcement,
                        block,
                        provider: provider.clone(),
                    },
                );
                let old_tip = engine.tip_hash();
                if let Err(error) = self.apply_ready_blocks(engine, hasher) {
                    self.abort_sync(&provider, engine);
                    return Err(error);
                }
                let activated =
                    self.finish_sync_if_ready(&provider, engine, hasher, &mut outbound)?;
                if engine.tip_hash() != old_tip {
                    for peer in self.peers.iter() {
                        if peer.id != from {
                            outbound.push(OutboundPacket {
                                to: peer.id.clone(),
                                message: self.status(engine),
                            });
                        }
                    }
                }
                if !activated
                    && !self
                        .sync
                        .requested_blocks
                        .values()
                        .any(|(peer_id, _)| peer_id == from)
                {
                    self.request_more_headers(from, engine, &mut outbound)?;
                }
            }
            P2pMessage::AnnounceTx(tx) => {
                self.peer(from)?;
                if let HybridTx::Transparent { tx: transfer, .. } = &tx {
                    if engine.is_transparent_authorization_consumed(transfer) {
                        let id = transfer.authorization_id(&engine.genesis_seed);
                        return Err(P2pError::InvalidTransaction(ChainEngineError::Chain(
                            HybridChainError::ReplayTransparentAuthorization(id),
                        )));
                    }
                }
                if let HybridTx::Confidential {
                    tx: confidential_tx,
                    challenge,
                    ..
                } = &tx
                {
                    verify_confidential_tx_against_outputs(
                        confidential_tx,
                        &engine.state.spent_key_images,
                        &engine.state.valid_outputs,
                        challenge.occupancy_ppm,
                    )
                    .map_err(|error| {
                        P2pError::InvalidTransaction(ChainEngineError::Chain(
                            HybridChainError::Privacy(error),
                        ))
                    })?;
                }
                let digest = hybrid_tx_digest(&tx);
                if !self.seen_tx_digests.contains(&digest) {
                    let anchors = engine.recent_block_hashes();
                    match engine
                        .mempool
                        .insert_tx(tx.clone(), &engine.genesis_seed, &anchors)
                    {
                        Ok(_) => {
                            self.remember_tx(digest);
                            for peer in self.peers.iter() {
                                if peer.id != from {
                                    outbound.push(OutboundPacket {
                                        to: peer.id.clone(),
                                        message: P2pMessage::AnnounceTx(tx.clone()),
                                    });
                                }
                            }
                        }
                        Err(ChainEngineError::DuplicateTx(_))
                        | Err(ChainEngineError::DuplicateTransparentAuthorization(_))
                        | Err(ChainEngineError::DuplicatePendingKeyImage(_)) => {
                            self.remember_tx(digest);
                        }
                        Err(error) => return Err(P2pError::InvalidTransaction(error)),
                    }
                }
            }
            P2pMessage::Ping(nonce) => {
                self.peer(from)?;
                outbound.push(OutboundPacket {
                    to: from.to_string(),
                    message: P2pMessage::Pong(nonce),
                });
            }
            P2pMessage::Pong(_) => {
                self.peer(from)?;
            }
        }
        Ok(outbound)
    }

    /// Handles one queued transport message and sends all resulting packets.
    #[cfg(test)]
    pub fn poll_transport<T: Transport, H: RandomXHasher>(
        &mut self,
        transport: &mut T,
        engine: &mut ChainEngine,
        hasher: &H,
        miner_id: &str,
    ) -> Result<bool, P2pError> {
        let Some((from, message)) = transport.receive(&self.peer_id) else {
            return Ok(false);
        };
        let outbound = self.handle_message(&from, message, engine, hasher, miner_id)?;
        for packet in outbound {
            transport.send(&self.peer_id, &packet.to, packet.message)?;
        }
        Ok(true)
    }

    fn peer(&self, peer_id: &str) -> Result<&PeerInfo, P2pError> {
        self.peers
            .get(peer_id)
            .ok_or_else(|| P2pError::UnknownPeer(peer_id.to_string()))
    }

    fn peer_mut(&mut self, peer_id: &str) -> Result<&mut PeerInfo, P2pError> {
        self.peers
            .peers
            .get_mut(peer_id)
            .ok_or_else(|| P2pError::UnknownPeer(peer_id.to_string()))
    }

    fn remember_tx(&mut self, digest: Hash256) {
        if self.seen_tx_digests.insert(digest) {
            self.seen_tx_order.push_back(digest);
            while self.seen_tx_order.len() > MAX_SEEN_TX_DIGESTS {
                if let Some(expired) = self.seen_tx_order.pop_front() {
                    self.seen_tx_digests.remove(&expired);
                }
            }
        }
    }

    fn request_more_headers(
        &mut self,
        peer_id: &str,
        engine: &mut ChainEngine,
        outbound: &mut Vec<OutboundPacket>,
    ) -> Result<(), P2pError> {
        let Some(peer) = self.peers.get(peer_id).cloned() else {
            return Ok(());
        };
        let Some(session) = self.sync.sessions.get(peer_id) else {
            return Ok(());
        };
        if session.headers_complete {
            return Ok(());
        }
        if session.header_batches >= MAX_SYNC_ITERATIONS_PER_SESSION
            || session.headers_received >= MAX_SYNC_BLOCKS_PER_SESSION
        {
            self.abort_sync(peer_id, engine);
            return Err(P2pError::SyncLimitExceeded {
                max_blocks: MAX_SYNC_BLOCKS_PER_SESSION,
                max_iterations: MAX_SYNC_ITERATIONS_PER_SESSION,
            });
        }
        if peer.tip_work > engine.current_tip_work()
            && self.sync.requested_headers.insert(peer_id.to_string())
        {
            outbound.push(OutboundPacket {
                to: peer_id.to_string(),
                message: P2pMessage::GetHeaders {
                    locator: build_locator(engine, self.sync.peer_locators.get(peer_id).copied()),
                },
            });
        }
        Ok(())
    }

    fn apply_ready_blocks<H: RandomXHasher>(
        &mut self,
        engine: &mut ChainEngine,
        hasher: &H,
    ) -> Result<(), P2pError> {
        loop {
            let ready_hash = self.sync.pending_blocks.iter().find_map(|(hash, pending)| {
                let parent = pending.block.header.prev_block_hash;
                (pending.block.header.height == 0 || engine.has_block(&parent)).then_some(*hash)
            });
            let Some(hash) = ready_hash else {
                break;
            };
            let pending = self
                .sync
                .pending_blocks
                .remove(&hash)
                .expect("pending block exists");
            let occupancy = pending.announcement.occupancy_ppm;
            let was_known = engine.has_block(&hash);
            engine
                .stage_block(pending.block.clone(), hasher, occupancy)
                .map_err(P2pError::Chain)?;
            if !was_known {
                if let Some(session) = self.sync.sessions.get_mut(&pending.provider) {
                    session.staged_hashes.push(hash);
                }
            }
            if let Some(store) = &self.store {
                store
                    .write_block(&hash, &pending.block)
                    .map_err(persistence_error)?;
            }
        }
        Ok(())
    }

    fn finish_sync_if_ready<H: RandomXHasher>(
        &mut self,
        peer_id: &str,
        engine: &mut ChainEngine,
        hasher: &H,
        outbound: &mut Vec<OutboundPacket>,
    ) -> Result<bool, P2pError> {
        let ready = self.sync.sessions.get(peer_id).is_some_and(|session| {
            session.headers_complete
                && !self
                    .sync
                    .requested_blocks
                    .values()
                    .any(|(provider, _)| provider == peer_id)
                && !self
                    .sync
                    .pending_blocks
                    .values()
                    .any(|pending| pending.provider == peer_id)
        });
        if !ready {
            return Ok(false);
        }

        let session = self
            .sync
            .sessions
            .get(peer_id)
            .expect("ready session exists");
        let Some(target_hash) = session.tip_hash else {
            self.abort_sync(peer_id, engine);
            return Err(P2pError::InvalidMessage(
                "sync session has no announced tip",
            ));
        };
        if !engine.has_block(&target_hash) {
            self.abort_sync(peer_id, engine);
            return Err(P2pError::InvalidMessage(
                "peer completed headers without providing the announced tip",
            ));
        }

        let target_work = engine
            .stored_block_info(&target_hash)
            .expect("checked staged tip exists")
            .chainwork;
        let activated = target_work > engine.current_tip_work();
        if activated {
            if let Err(error) = engine.activate_chain(target_hash, hasher) {
                self.abort_sync(peer_id, engine);
                return Err(P2pError::Chain(error));
            }
            if let Some(store) = &self.store {
                if let Err(error) = store.save_engine_snapshot(engine) {
                    self.abort_sync(peer_id, engine);
                    return Err(persistence_error(error));
                }
            }
            outbound.extend(self.announce_tip(engine));
        } else if let Some(session) = self.sync.sessions.get(peer_id) {
            engine.discard_staged_blocks(&session.staged_hashes);
        }

        self.sync.sessions.remove(peer_id);
        self.sync.requested_headers.remove(peer_id);
        self.sync.peer_locators.remove(peer_id);
        Ok(activated)
    }

    fn abort_sync(&mut self, peer_id: &str, engine: &mut ChainEngine) {
        self.sync.requested_headers.remove(peer_id);
        self.sync
            .requested_blocks
            .retain(|_, (provider, _)| provider != peer_id);
        self.sync
            .pending_blocks
            .retain(|_, pending| pending.provider != peer_id);
        self.sync.peer_locators.remove(peer_id);
        if let Some(session) = self.sync.sessions.remove(peer_id) {
            engine.discard_staged_blocks(&session.staged_hashes);
        }
    }
}

/// Encodes a protocol version, bounded binary payload, and BLAKE3 frame checksum.
pub fn encode_message(message: &P2pMessage) -> Result<Vec<u8>, P2pError> {
    let payload = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_ENCODED_MESSAGE_BYTES)
        .serialize(message)
        .map_err(|_| P2pError::InvalidMessage("message serialization failed"))?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload.len() + CHECKSUM_SIZE);
    frame.extend_from_slice(MESSAGE_MAGIC);
    frame.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    frame.extend_from_slice(&payload);
    let checksum = blake3::hash(&frame);
    frame.extend_from_slice(checksum.as_bytes());
    Ok(frame)
}

/// Verifies protocol framing and checksum before deserializing a bounded message.
pub fn decode_message(frame: &[u8]) -> Result<P2pMessage, P2pError> {
    let max_frame = FRAME_HEADER_SIZE as u64 + MAX_ENCODED_MESSAGE_BYTES + CHECKSUM_SIZE as u64;
    if frame.len() as u64 > max_frame {
        return Err(P2pError::MessageTooLarge {
            actual: frame.len(),
            max: max_frame as usize,
        });
    }
    if frame.len() < FRAME_HEADER_SIZE + CHECKSUM_SIZE || &frame[..8] != MESSAGE_MAGIC {
        return Err(P2pError::InvalidMessage("invalid frame header"));
    }
    let version = u32::from_le_bytes(frame[8..12].try_into().expect("fixed version size"));
    if version != PROTOCOL_VERSION {
        return Err(P2pError::ProtocolVersionMismatch(version));
    }
    let payload_len = u64::from_le_bytes(frame[12..20].try_into().expect("fixed length size"));
    if payload_len > MAX_ENCODED_MESSAGE_BYTES
        || frame.len() as u64 != FRAME_HEADER_SIZE as u64 + payload_len + CHECKSUM_SIZE as u64
    {
        return Err(P2pError::InvalidMessage("inconsistent frame length"));
    }
    let checksum_start = frame.len() - CHECKSUM_SIZE;
    let expected: Hash32 = frame[checksum_start..]
        .try_into()
        .expect("fixed checksum size");
    let actual = *blake3::hash(&frame[..checksum_start]).as_bytes();
    if expected != actual {
        return Err(P2pError::InvalidMessage("checksum mismatch"));
    }
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_ENCODED_MESSAGE_BYTES)
        .deserialize(&frame[FRAME_HEADER_SIZE..checksum_start])
        .map_err(|_| P2pError::InvalidMessage("message payload is malformed"))
}

/// Transport adapters move typed protocol messages without owning chain logic.
#[cfg(test)]
pub trait Transport {
    fn send(&mut self, from: &str, to: &str, message: P2pMessage) -> Result<(), P2pError>;
    fn receive(&mut self, recipient: &str) -> Option<(PeerId, P2pMessage)>;
}

#[cfg(test)]
#[derive(Debug, Default)]
pub struct InMemoryMesh {
    inboxes: HashMap<PeerId, VecDeque<(PeerId, P2pMessage)>>,
}

#[cfg(test)]
impl InMemoryMesh {
    pub fn register(&mut self, peer_id: impl Into<PeerId>) {
        self.inboxes.entry(peer_id.into()).or_default();
    }

    pub fn pending_messages(&self, peer_id: &str) -> usize {
        self.inboxes.get(peer_id).map_or(0, VecDeque::len)
    }
}

fn build_locator(engine: &ChainEngine, preferred: Option<Hash256>) -> Vec<Hash256> {
    let mut locator = Vec::with_capacity(MAX_BATCH_BLOCKS);
    if let Some(hash) = preferred {
        locator.push(hash);
    }
    for hash in engine.canonical_hashes().iter().rev() {
        if locator.len() == MAX_BATCH_BLOCKS {
            break;
        }
        if !locator.contains(hash) {
            locator.push(*hash);
        }
    }
    locator
}

fn header_announcement(info: StoredBlockInfo) -> HeaderAnnouncement {
    HeaderAnnouncement {
        hash: info.hash,
        header: info.block.header,
        occupancy_ppm: info.occupancy_ppm,
    }
}

fn validate_header_batch(
    entries: &[HeaderAnnouncement],
    engine: &ChainEngine,
) -> Result<(), P2pError> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut parent_header = None;
    let mut parent_hash = None;
    let mut recent_headers = Vec::new();

    for (index, entry) in entries.iter().enumerate() {
        if entry.hash != entry.header.structural_digest() {
            return Err(P2pError::InvalidMessage("header hash mismatch"));
        }
        if entry.header.height == 0 {
            if index != 0 {
                return Err(P2pError::InvalidMessage(
                    "genesis header appears after the start of the batch",
                ));
            }
            if entry.header.prev_block_hash != [0; 32] {
                return Err(P2pError::InvalidMessage("invalid genesis header"));
            }
            parent_header = Some(entry.header.clone());
            parent_hash = Some(entry.hash);
            recent_headers.clear();
            continue;
        }

        if index == 0 {
            let parent = engine.header_by_hash(&entry.header.prev_block_hash).ok_or(
                P2pError::InvalidMessage("header batch does not connect to a known block"),
            )?;
            if entry.header.height != parent.height.saturating_add(1) {
                return Err(P2pError::InvalidMessage("headers are not contiguous"));
            }
            parent_header = Some(parent.clone());
            recent_headers = engine.recent_ancestor_headers(
                &entry.header.prev_block_hash,
                MEDIAN_TIME_PAST_BLOCKS.saturating_sub(1),
            );
        } else if entry.header.height
            != parent_header
                .as_ref()
                .expect("previous header exists")
                .height
                .saturating_add(1)
            || Some(entry.header.prev_block_hash) != parent_hash
        {
            return Err(P2pError::InvalidMessage("headers are not contiguous"));
        }

        let parent = parent_header
            .as_ref()
            .expect("non-genesis header has a parent");
        let expected_target = if entry.header.height % DIFFICULTY_RETARGET_WINDOW_BLOCKS == 0 {
            let start_height = entry
                .header
                .height
                .saturating_sub(DIFFICULTY_RETARGET_WINDOW_BLOCKS);
            let start_header = entries[..index]
                .iter()
                .rev()
                .find(|candidate| candidate.header.height == start_height)
                .map(|candidate| &candidate.header)
                .or_else(|| {
                    engine.ancestor_header(&entries[0].header.prev_block_hash, start_height)
                })
                .ok_or(P2pError::InvalidMessage(
                    "missing difficulty retarget history",
                ))?;
            Some(retarget_difficulty_with_window(
                &parent.difficulty_target,
                DIFFICULTY_RETARGET_WINDOW_BLOCKS,
                start_header.timestamp,
                parent.timestamp,
            ))
        } else {
            Some(parent.difficulty_target)
        };
        entry
            .header
            .validate_parent_with_history(parent, &recent_headers, expected_target.as_ref())
            .map_err(|error| P2pError::Chain(ChainEngineError::Consensus(error)))?;

        recent_headers.insert(0, parent.clone());
        recent_headers.truncate(MEDIAN_TIME_PAST_BLOCKS.saturating_sub(1));
        parent_header = Some(entry.header.clone());
        parent_hash = Some(entry.hash);
    }

    Ok(())
}

fn persistence_error(error: PersistenceError) -> P2pError {
    P2pError::Persistence(error.to_string())
}

/// Computes the BLAKE3 fingerprint of a DER-encoded X.509 node certificate.
pub fn certificate_fingerprint(cert_der: &[u8]) -> Hash32 {
    *blake3::hash(cert_der).as_bytes()
}

#[derive(Debug)]
struct FingerprintVerifier {
    expected_fingerprint: Option<Hash32>,
}

impl FingerprintVerifier {
    fn check_cert(&self, cert: &CertificateDer<'_>) -> Result<(), TlsError> {
        if cert.is_empty() {
            return Err(TlsError::General("empty peer certificate".into()));
        }
        if let Some(expected) = self.expected_fingerprint {
            let actual = certificate_fingerprint(cert.as_ref());
            if actual != expected {
                return Err(TlsError::General(
                    "TLS certificate fingerprint mismatch".into(),
                ));
            }
        }
        Ok(())
    }
}

#[allow(deprecated)]
impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.check_cert(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
impl ClientCertVerifier for FingerprintVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.check_cert(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct NodeTlsIdentity {
    pub cert_der: CertificateDer<'static>,
    key_der: PrivatePkcs8KeyDer<'static>,
    pub fingerprint: Hash32,
}

#[allow(deprecated)]
impl NodeTlsIdentity {
    pub fn generate(peer_id: &str) -> Result<Self, P2pError> {
        let subject = if peer_id.trim().is_empty() {
            "sul-node"
        } else {
            peer_id
        };
        let certified =
            rcgen::generate_simple_self_signed(vec![subject.to_string(), "localhost".into()])
                .map_err(|err| {
                    P2pError::Transport(format!("failed to generate node TLS cert: {err}"))
                })?;
        let cert_der = certified.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
        let fingerprint = certificate_fingerprint(cert_der.as_ref());
        Ok(Self {
            cert_der,
            key_der,
            fingerprint,
        })
    }

    pub fn server_config(&self) -> Result<Arc<ServerConfig>, P2pError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(FingerprintVerifier {
            expected_fingerprint: None,
        });
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| P2pError::Transport(format!("TLS server protocol error: {err}")))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![self.cert_der.clone()],
                PrivateKeyDer::Pkcs8(self.key_der.clone_key()),
            )
            .map_err(|err| P2pError::Transport(format!("TLS server cert error: {err}")))?;
        Ok(Arc::new(config))
    }

    pub fn client_config(
        &self,
        expected_server_fingerprint: Option<Hash32>,
    ) -> Result<Arc<ClientConfig>, P2pError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(FingerprintVerifier {
            expected_fingerprint: expected_server_fingerprint,
        });
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| P2pError::Transport(format!("TLS client protocol error: {err}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(
                vec![self.cert_der.clone()],
                PrivateKeyDer::Pkcs8(self.key_der.clone_key()),
            )
            .map_err(|err| P2pError::Transport(format!("TLS client cert error: {err}")))?;
        Ok(Arc::new(config))
    }
}

pub const CRYPTO_SUITE_V1_BLAKE3: u16 = 1;
const DOMAIN_HELLO_AUTH_V1: &[u8] = b"SUL_P2P_HELLO_AUTH_SUITE1_V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u16)]
pub enum CryptoSuite {
    Blake3V1 = CRYPTO_SUITE_V1_BLAKE3,
}

impl CryptoSuite {
    pub fn from_code(code: u16) -> Option<Self> {
        match code {
            CRYPTO_SUITE_V1_BLAKE3 => Some(Self::Blake3V1),
            _ => None,
        }
    }

    pub const fn as_code(self) -> u16 {
        self as u16
    }

    pub fn hash_bytes(self, data: &[u8]) -> Hash32 {
        match self {
            Self::Blake3V1 => *blake3::hash(data).as_bytes(),
        }
    }

    pub fn keyed_mac(self, key: &[u8; 32], domain: &[u8], parts: &[&[u8]]) -> Hash32 {
        match self {
            Self::Blake3V1 => {
                let mut hasher = blake3::Hasher::new_keyed(key);
                hasher.update(&(domain.len() as u64).to_le_bytes());
                hasher.update(domain);
                for part in parts {
                    hasher.update(&(part.len() as u64).to_le_bytes());
                    hasher.update(part);
                }
                *hasher.finalize().as_bytes()
            }
        }
    }
}

fn derive_peer_auth_key(peer_id: &str, secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("DNK_P2P_PEER_AUTH_KEY_V1");
    hasher.update(secret);
    hasher.update(peer_id.as_bytes());
    *hasher.finalize().as_bytes()
}

pub fn compute_hello_proof_with_suite(
    suite: CryptoSuite,
    secret_key: &[u8; 32],
    network_id: &Hash256,
    genesis_hash: &Hash256,
    peer_id: &str,
    tls_fingerprint: &Hash32,
) -> Hash32 {
    suite.keyed_mac(
        secret_key,
        DOMAIN_HELLO_AUTH_V1,
        &[
            &suite.as_code().to_le_bytes(),
            network_id.as_slice(),
            genesis_hash.as_slice(),
            tls_fingerprint.as_slice(),
            peer_id.as_bytes(),
        ],
    )
}

pub fn compute_hello_proof(
    secret_key: &[u8; 32],
    network_id: &Hash256,
    genesis_hash: &Hash256,
    peer_id: &str,
    tls_fingerprint: &Hash32,
) -> Hash32 {
    compute_hello_proof_with_suite(
        CryptoSuite::Blake3V1,
        secret_key,
        network_id,
        genesis_hash,
        peer_id,
        tls_fingerprint,
    )
}

pub fn verify_hello_proof_with_suite(
    suite: CryptoSuite,
    secret_key: &[u8; 32],
    network_id: &Hash256,
    genesis_hash: &Hash256,
    peer_id: &str,
    tls_fingerprint: &Hash32,
    proof: &Hash32,
) -> bool {
    compute_hello_proof_with_suite(
        suite,
        secret_key,
        network_id,
        genesis_hash,
        peer_id,
        tls_fingerprint,
    ) == *proof
}

pub fn verify_hello_proof(
    secret_key: &[u8; 32],
    network_id: &Hash256,
    genesis_hash: &Hash256,
    peer_id: &str,
    tls_fingerprint: &Hash32,
    proof: &Hash32,
) -> bool {
    verify_hello_proof_with_suite(
        CryptoSuite::Blake3V1,
        secret_key,
        network_id,
        genesis_hash,
        peer_id,
        tls_fingerprint,
        proof,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_state::HybridTx;
    use crate::params::ATOMIC_UNITS_PER_SUL;
    use crate::pow_randomx::MockRandomXHasher;

    const TEST_SECRET: [u8; 32] = [0x5A; 32];

    fn test_node(peer_id: impl Into<String>, network: Hash256, genesis: Hash256) -> P2pNode {
        P2pNode::new(peer_id, network, genesis).with_peer_auth_key(TEST_SECRET)
    }

    fn empty_block(
        seed: &Hash256,
        height: u64,
        parent_hash: Hash256,
        timestamp: u64,
        occupancy_ppm: u128,
    ) -> Block {
        empty_block_with_target(
            seed,
            height,
            parent_hash,
            timestamp,
            [0xFF; 32],
            occupancy_ppm,
        )
    }

    fn empty_block_with_target(
        seed: &Hash256,
        height: u64,
        parent_hash: Hash256,
        timestamp: u64,
        difficulty_target: Hash256,
        _occupancy_ppm: u128,
    ) -> Block {
        let mut header = BlockHeader {
            version: 1,
            height,
            prev_block_hash: parent_hash,
            merkle_root: compute_block_merkle_root(&[], "miner", 0),
            timestamp,
            difficulty_target,
            nonce: 0,
        };
        let hasher = MockRandomXHasher;
        while header.verify_pow(&hasher, seed).is_err() {
            header.nonce = header.nonce.wrapping_add(1);
        }
        Block {
            header,
            reward_recipient: "miner".into(),
            txs: Vec::new(),
        }
    }

    fn authenticated_hello(
        peer_id: &str,
        network_id: Hash256,
        genesis_hash: Hash256,
        tls_fingerprint: Hash32,
    ) -> P2pMessage {
        P2pMessage::Hello {
            network_id,
            genesis_hash,
            peer_id: peer_id.to_string(),
            tls_fingerprint,
            auth_proof: compute_hello_proof_with_suite(
                CryptoSuite::Blake3V1,
                &derive_peer_auth_key(peer_id, &TEST_SECRET),
                &network_id,
                &genesis_hash,
                peer_id,
                &tls_fingerprint,
            ),
            crypto_suite: CryptoSuite::Blake3V1.as_code(),
        }
    }

    fn connect_tls_pair(
        client: &mut TcpPeerTransport,
        client_peer_id: &str,
        server: &mut TcpPeerTransport,
        expected_fingerprint: Option<Hash32>,
    ) {
        let address = server.local_addr().unwrap();
        std::thread::scope(|scope| {
            let connection = scope.spawn(|| {
                client.connect_peer_with_fingerprint(client_peer_id, address, expected_fingerprint)
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if server.accept_incoming().unwrap() > 0 {
                    connection.join().unwrap().unwrap();
                    break;
                }
                assert!(Instant::now() < deadline, "TLS connection was not accepted");
                std::thread::sleep(Duration::from_millis(1));
            }
        });
    }

    fn handshake(
        left_node: &mut P2pNode,
        right_node: &mut P2pNode,
        left_engine: &mut ChainEngine,
        right_engine: &mut ChainEngine,
        mesh: &mut InMemoryMesh,
    ) {
        mesh.register(&left_node.peer_id);
        mesh.register(&right_node.peer_id);
        mesh.send(&left_node.peer_id, &right_node.peer_id, left_node.hello())
            .unwrap();
        mesh.send(&right_node.peer_id, &left_node.peer_id, right_node.hello())
            .unwrap();
        let hasher = MockRandomXHasher;
        for _ in 0..8 {
            let mut did_work = false;
            did_work |= left_node
                .poll_transport(mesh, left_engine, &hasher, "miner")
                .unwrap();
            did_work |= right_node
                .poll_transport(mesh, right_engine, &hasher, "miner")
                .unwrap();
            if !did_work {
                break;
            }
        }
    }

    fn synchronize(
        left_node: &mut P2pNode,
        right_node: &mut P2pNode,
        left_engine: &mut ChainEngine,
        right_engine: &mut ChainEngine,
        mesh: &mut InMemoryMesh,
    ) {
        let hasher = MockRandomXHasher;
        for _ in 0..1_000 {
            let mut did_work = false;
            did_work |= left_node
                .poll_transport(mesh, left_engine, &hasher, "miner")
                .unwrap();
            did_work |= right_node
                .poll_transport(mesh, right_engine, &hasher, "miner")
                .unwrap();
            if !did_work {
                break;
            }
        }
        assert_eq!(mesh.pending_messages(&left_node.peer_id), 0);
        assert_eq!(mesh.pending_messages(&right_node.peer_id), 0);
    }

    #[test]
    fn p2p_message_roundtrip_checks_version_and_checksum() {
        let message = P2pMessage::Ping(42);
        let frame = encode_message(&message).unwrap();
        assert_eq!(decode_message(&frame).unwrap(), message);

        let status = P2pMessage::Status {
            tip_height: 9,
            tip_hash: Some([0xA5; 32]),
            tip_work: ChainWork::from_difficulty_target(&[0; 32]),
        };
        assert_eq!(
            decode_message(&encode_message(&status).unwrap()).unwrap(),
            status
        );

        let mut damaged = frame.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(matches!(
            decode_message(&damaged),
            Err(P2pError::InvalidMessage("checksum mismatch"))
        ));

        let mut unsupported = frame;
        unsupported[8..12].copy_from_slice(&(PROTOCOL_VERSION + 1).to_le_bytes());
        assert!(matches!(
            decode_message(&unsupported),
            Err(P2pError::ProtocolVersionMismatch(_))
        ));
    }

    #[test]
    fn mesh_handshake_and_sync_fetch_blocks_in_chain_order() {
        let seed = [0xA1; 32];
        let network = [0xB2; 32];
        // 1_700_000_000 is a fixed timestamp for test genesis blocks; 100_000 is the occupancy in ppm.
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let mut left_engine = ChainEngine::new(seed, 1_000, 125);
        let mut right_engine = ChainEngine::new(seed, 1_000, 125);
        let hasher = MockRandomXHasher;
        left_engine
            .submit_block(genesis.clone(), &hasher, "miner", 0)
            .unwrap();
        right_engine
            .submit_block(genesis, &hasher, "miner", 0)
            .unwrap();
        let child = empty_block(&seed, 1, genesis_hash, 1_700_000_120, 200_000);
        left_engine
            .submit_block(child, &hasher, "miner", 0)
            .unwrap();

        let mut left_node = test_node("left", network, genesis_hash);
        let mut right_node = test_node("right", network, genesis_hash);
        let mut mesh = InMemoryMesh::default();
        handshake(
            &mut left_node,
            &mut right_node,
            &mut left_engine,
            &mut right_engine,
            &mut mesh,
        );
        synchronize(
            &mut left_node,
            &mut right_node,
            &mut left_engine,
            &mut right_engine,
            &mut mesh,
        );

        assert_eq!(right_engine.tip_hash(), left_engine.tip_hash());
        assert_eq!(
            right_engine.current_tip_work(),
            left_engine.current_tip_work()
        );
    }

    #[test]
    fn mesh_sync_resolves_a_fork_by_chainwork_and_persists_the_new_tip() {
        let seed = [0xC1; 32];
        let network = [0xD2; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;
        let mut left_engine = ChainEngine::new(seed, 1_000, 125);
        let mut right_engine = ChainEngine::new(seed, 1_000, 125);
        left_engine
            .submit_block(genesis.clone(), &hasher, "miner", 0)
            .unwrap();
        right_engine
            .submit_block(genesis, &hasher, "miner", 0)
            .unwrap();

        let left_child = empty_block(&seed, 1, genesis_hash, 1_700_000_120, 200_000);
        let left_child_hash = left_child.header.structural_digest();
        left_engine
            .submit_block(left_child, &hasher, "miner", 0)
            .unwrap();
        left_engine
            .submit_block(
                empty_block(&seed, 2, left_child_hash, 1_700_000_240, 300_000),
                &hasher,
                "miner",
                0,
            )
            .unwrap();

        let right_child = empty_block(&seed, 1, genesis_hash, 1_700_000_121, 400_000);
        right_engine
            .submit_block(right_child, &hasher, "miner", 0)
            .unwrap();

        let store_dir =
            std::env::temp_dir().join(format!("sul_p2p_sync_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&store_dir);
        let store = DiskStore::new(&store_dir).unwrap();
        let mut left_node = test_node("left", network, genesis_hash);
        let mut right_node = test_node("right", network, genesis_hash).with_store(store.clone());
        let mut mesh = InMemoryMesh::default();
        handshake(
            &mut left_node,
            &mut right_node,
            &mut left_engine,
            &mut right_engine,
            &mut mesh,
        );
        synchronize(
            &mut left_node,
            &mut right_node,
            &mut left_engine,
            &mut right_engine,
            &mut mesh,
        );

        assert_eq!(right_engine.tip_hash(), left_engine.tip_hash());
        let tip_hash = right_engine.tip_hash().unwrap();
        assert_eq!(
            store
                .read_block(&tip_hash)
                .unwrap()
                .header
                .structural_digest(),
            tip_hash
        );
        assert_eq!(
            store.load_engine_snapshot().unwrap().tip_hash(),
            Some(tip_hash)
        );
        std::fs::remove_dir_all(store_dir).unwrap();
    }

    #[test]
    fn mesh_paginates_sync_for_a_fork_longer_than_one_header_batch() {
        let seed = [0xE1; 32];
        let network = [0xF2; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;
        let mut remote_engine = ChainEngine::new(seed, 1_000, 125);
        let mut local_engine = ChainEngine::new(seed, 1_000, 125);
        remote_engine
            .submit_block(genesis.clone(), &hasher, "miner", 0)
            .unwrap();
        local_engine
            .submit_block(genesis, &hasher, "miner", 0)
            .unwrap();

        let mut remote_parent = genesis_hash;
        let mut remote_target = [0xFF; 32];
        for height in 1..=70 {
            let timestamp = 1_700_000_000 + height * 120;
            if height == DIFFICULTY_RETARGET_WINDOW_BLOCKS {
                remote_target = retarget_difficulty_with_window(
                    &remote_target,
                    DIFFICULTY_RETARGET_WINDOW_BLOCKS,
                    1_700_000_000,
                    timestamp - 120,
                );
            }
            let block = empty_block_with_target(
                &seed,
                height,
                remote_parent,
                timestamp,
                remote_target,
                200_000,
            );
            remote_parent = block.header.structural_digest();
            remote_engine
                .submit_block(block, &hasher, "miner", 0)
                .unwrap();
        }

        let mut local_parent = genesis_hash;
        let mut local_target = [0xFF; 32];
        for height in 1..=65 {
            let timestamp = 1_700_000_001 + height * 120;
            if height == DIFFICULTY_RETARGET_WINDOW_BLOCKS {
                local_target = retarget_difficulty_with_window(
                    &local_target,
                    DIFFICULTY_RETARGET_WINDOW_BLOCKS,
                    1_700_000_000,
                    timestamp - 120,
                );
            }
            let block = empty_block_with_target(
                &seed,
                height,
                local_parent,
                timestamp,
                local_target,
                300_000,
            );
            local_parent = block.header.structural_digest();
            local_engine
                .submit_block(block, &hasher, "miner", 0)
                .unwrap();
        }

        let mut remote_node = test_node("remote", network, genesis_hash);
        let mut local_node = test_node("local", network, genesis_hash);
        let mut mesh = InMemoryMesh::default();
        handshake(
            &mut remote_node,
            &mut local_node,
            &mut remote_engine,
            &mut local_engine,
            &mut mesh,
        );
        synchronize(
            &mut remote_node,
            &mut local_node,
            &mut remote_engine,
            &mut local_engine,
            &mut mesh,
        );

        assert_eq!(local_engine.tip_hash(), remote_engine.tip_hash());
        assert_eq!(
            local_engine.current_tip_work(),
            remote_engine.current_tip_work()
        );
    }

    #[test]
    fn sync_stages_partial_fork_without_changing_canonical_tip() {
        let seed = [0x71; 32];
        let network = [0x72; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;
        let mut remote_engine = ChainEngine::new(seed, 1_000, 125);
        let mut local_engine = ChainEngine::new(seed, 1_000, 125);
        remote_engine
            .submit_block(genesis.clone(), &hasher, "miner", 0)
            .unwrap();
        local_engine
            .submit_block(genesis, &hasher, "miner", 0)
            .unwrap();
        let first = empty_block(&seed, 1, genesis_hash, 1_700_000_120, 100_000);
        let first_hash = first.header.structural_digest();
        remote_engine
            .submit_block(first, &hasher, "miner", 0)
            .unwrap();
        remote_engine
            .submit_block(
                empty_block(&seed, 2, first_hash, 1_700_000_240, 100_000),
                &hasher,
                "miner",
                0,
            )
            .unwrap();

        let mut remote = test_node("remote", network, genesis_hash);
        let mut local = test_node("local", network, genesis_hash);
        remote
            .handle_message("local", local.hello(), &mut remote_engine, &hasher, "miner")
            .unwrap();
        local
            .handle_message(
                "remote",
                remote.hello(),
                &mut local_engine,
                &hasher,
                "miner",
            )
            .unwrap();

        let status = remote.status(&remote_engine);
        let request = local
            .handle_message("remote", status, &mut local_engine, &hasher, "miner")
            .unwrap()
            .remove(0);
        let headers = remote
            .handle_message(
                "local",
                request.message,
                &mut remote_engine,
                &hasher,
                "miner",
            )
            .unwrap()
            .remove(0);
        let block_request = local
            .handle_message(
                "remote",
                headers.message,
                &mut local_engine,
                &hasher,
                "miner",
            )
            .unwrap()
            .remove(0);
        let blocks = remote
            .handle_message(
                "local",
                block_request.message,
                &mut remote_engine,
                &hasher,
                "miner",
            )
            .unwrap();
        assert_eq!(blocks.len(), 2);

        local
            .handle_message(
                "remote",
                blocks[0].message.clone(),
                &mut local_engine,
                &hasher,
                "miner",
            )
            .unwrap();
        assert_eq!(local_engine.tip_hash(), Some(genesis_hash));

        local
            .handle_message(
                "remote",
                blocks[1].message.clone(),
                &mut local_engine,
                &hasher,
                "miner",
            )
            .unwrap();
        assert_eq!(local_engine.tip_hash(), remote_engine.tip_hash());
    }

    #[test]
    fn sync_rejects_header_batches_over_session_limits() {
        let seed = [0x81; 32];
        let network = [0x82; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        engine.submit_block(genesis, &hasher, "miner", 0).unwrap();
        let mut node = test_node("local", network, genesis_hash);
        node.handle_message(
            "remote",
            test_node("remote", network, genesis_hash).hello(),
            &mut engine,
            &hasher,
            "miner",
        )
        .unwrap();

        for (header_batches, headers_received, entries) in [
            (MAX_SYNC_ITERATIONS_PER_SESSION, 0, Vec::new()),
            (
                0,
                MAX_SYNC_BLOCKS_PER_SESSION,
                vec![header_announcement(StoredBlockInfo {
                    hash: [0; 32],
                    parent_hash: Some(genesis_hash),
                    chainwork: ChainWork::ZERO,
                    occupancy_ppm: 0,
                    block: empty_block(&seed, 1, genesis_hash, 1_700_000_120, 200_000),
                })],
            ),
        ] {
            node.sync.sessions.insert(
                "remote".into(),
                SyncSession {
                    tip_hash: Some([0x99; 32]),
                    header_batches,
                    headers_received,
                    headers_complete: false,
                    staged_hashes: Vec::new(),
                },
            );
            node.sync.requested_headers.insert("remote".into());
            assert!(matches!(
                node.handle_message(
                    "remote",
                    P2pMessage::Headers { entries },
                    &mut engine,
                    &hasher,
                    "miner",
                ),
                Err(P2pError::SyncLimitExceeded { .. })
            ));
            assert!(!node.sync.sessions.contains_key("remote"));
        }
    }

    #[test]
    fn header_validation_rejects_invalid_median_time_and_target() {
        let seed = [0x91; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        engine.submit_block(genesis, &hasher, "miner", 0).unwrap();

        let same_timestamp = empty_block(&seed, 1, genesis_hash, 1_700_000_000, 200_000);
        let announcement = header_announcement(StoredBlockInfo {
            hash: same_timestamp.header.structural_digest(),
            parent_hash: Some(genesis_hash),
            chainwork: ChainWork::ZERO,
            occupancy_ppm: 0,
            block: same_timestamp,
        });
        assert!(matches!(
            validate_header_batch(&[announcement], &engine),
            Err(P2pError::Chain(ChainEngineError::Consensus(
                crate::pow_randomx::ConsensusError::InvalidMedianTimePast { .. }
            )))
        ));

        let mut wrong_target = empty_block(&seed, 1, genesis_hash, 1_700_000_120, 200_000);
        wrong_target.header.difficulty_target = [0xFE; 32];
        let announcement = header_announcement(StoredBlockInfo {
            hash: wrong_target.header.structural_digest(),
            parent_hash: Some(genesis_hash),
            chainwork: ChainWork::ZERO,
            occupancy_ppm: 0,
            block: wrong_target,
        });
        assert!(matches!(
            validate_header_batch(&[announcement], &engine),
            Err(P2pError::Chain(ChainEngineError::Consensus(
                crate::pow_randomx::ConsensusError::InvalidDifficultyTarget { .. }
            )))
        ));
    }

    #[test]
    fn peer_does_not_relay_confidential_tx_with_unknown_ring_members() {
        let seed = [0xA0; 32];
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        let mut node = test_node("local", [1; 32], [2; 32]);
        node.peers
            .insert(PeerInfo {
                id: "remote".into(),
                tip_height: 0,
                tip_hash: None,
                tip_work: ChainWork::ZERO,
            })
            .unwrap();
        let tx = HybridTx::Confidential {
            tx: crate::privacy::ConfidentialTx {
                inputs: vec![crate::privacy::RingCtInput {
                    ring_members: vec![[0x55; 32]],
                    ring_commitments: vec![crate::privacy::PedersenCommitment::zero()],
                    pseudo_commitment: crate::privacy::PedersenCommitment::zero(),
                    key_image: [0x66; 32],
                }],
                outputs: Vec::new(),
                discount_atomic: 0,
                signature: crate::privacy::RingCtSignature { inputs: Vec::new() },
            },
            challenge: crate::antispam::AntiSpamChallenge {
                prev_block_hash: [0; 32],
                tx_digest: [0; 32],
                amount_atomic: 1,
                occupancy_ppm: 0,
            },
            nonce: 0,
        };

        assert!(matches!(
            node.handle_message(
                "remote",
                P2pMessage::AnnounceTx(tx),
                &mut engine,
                &MockRandomXHasher,
                "miner",
            ),
            Err(P2pError::InvalidTransaction(ChainEngineError::Chain(
                HybridChainError::Privacy(crate::privacy::PrivacyError::UnknownRingMember(_))
            )))
        ));
        assert_eq!(engine.mempool.len(), 0);
    }

    #[test]
    fn mesh_rejects_mismatched_networks_and_relays_valid_transactions_once() {
        let seed = [0xA1; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;
        let mut left_engine = ChainEngine::new(seed, 1_000, 125);
        let mut right_engine = ChainEngine::new(seed, 1_000, 125);
        let mut downstream_engine = ChainEngine::new(seed, 1_000, 125);
        for engine in [&mut left_engine, &mut right_engine, &mut downstream_engine] {
            engine
                .submit_block(genesis.clone(), &hasher, "miner", 0)
                .unwrap();
        }

        let mut left_node = test_node("left", [1; 32], hash);
        let wrong_network_node = test_node("wrong", [2; 32], seed);
        assert!(matches!(
            left_node.handle_message(
                "wrong",
                wrong_network_node.hello(),
                &mut left_engine,
                &hasher,
                "miner"
            ),
            Err(P2pError::NetworkMismatch)
        ));

        let mut right_node = test_node("right", [1; 32], hash);
        let mut downstream_node = test_node("downstream", [1; 32], hash);
        let mut mesh = InMemoryMesh::default();
        handshake(
            &mut left_node,
            &mut right_node,
            &mut left_engine,
            &mut right_engine,
            &mut mesh,
        );
        handshake(
            &mut right_node,
            &mut downstream_node,
            &mut right_engine,
            &mut downstream_engine,
            &mut mesh,
        );
        let transfer = crate::ledger::test_transfer(&seed, 1, 2, ATOMIC_UNITS_PER_SUL);
        let challenge = crate::antispam::AntiSpamChallenge {
            prev_block_hash: hash,
            tx_digest: transfer.digest(),
            amount_atomic: ATOMIC_UNITS_PER_SUL,
            occupancy_ppm: 500_000,
        };
        let nonce = crate::antispam::solve_micro_pow(&challenge);
        let tx = HybridTx::Transparent {
            tx: transfer,
            challenge,
            nonce,
        };
        let tx_message = left_node.announce_tx(tx.clone());
        mesh.send(&left_node.peer_id, &right_node.peer_id, tx_message.clone())
            .unwrap();
        mesh.send(&left_node.peer_id, &right_node.peer_id, tx_message)
            .unwrap();
        for _ in 0..32 {
            let mut did_work = false;
            did_work |= left_node
                .poll_transport(&mut mesh, &mut left_engine, &hasher, "miner")
                .unwrap();
            did_work |= right_node
                .poll_transport(&mut mesh, &mut right_engine, &hasher, "miner")
                .unwrap();
            did_work |= downstream_node
                .poll_transport(&mut mesh, &mut downstream_engine, &hasher, "miner")
                .unwrap();
            if !did_work {
                break;
            }
        }

        assert_eq!(right_engine.mempool.len(), 1);
        assert_eq!(downstream_engine.mempool.len(), 1);
    }
    #[test]
    fn tcp_transport_exchanges_framed_messages_and_enforces_timeouts() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let server_fingerprint = server.tls_fingerprint();
        connect_tls_pair(&mut client, "server", &mut server, Some(server_fingerprint));
        let inbound_connection = server.connections.keys().next().unwrap().clone();

        assert_eq!(server.receive_framed(&inbound_connection).unwrap(), None);

        let network_id = [1; 32];
        let genesis_hash = [2; 32];
        let mut client_node = test_node("client", network_id, genesis_hash)
            .with_tls_fingerprint(client.tls_fingerprint());
        let mut server_node = test_node("server", network_id, genesis_hash)
            .with_tls_fingerprint(server.tls_fingerprint());
        let mut client_engine = ChainEngine::new(network_id, 1_000, 125);
        let mut server_engine = ChainEngine::new(network_id, 1_000, 125);
        let hasher = MockRandomXHasher;

        let hello = client_node.hello();
        client.send_framed("server", &hello).unwrap();
        let received_hello = server.receive_framed(&inbound_connection).unwrap().unwrap();
        assert_eq!(
            server_node.handle_message(
                "client",
                received_hello,
                &mut server_engine,
                &hasher,
                "miner",
            ),
            Ok(vec![OutboundPacket {
                to: "client".into(),
                message: server_node.status(&server_engine),
            }])
        );
        assert!(server.is_connected("client"));

        let server_hello = server_node.hello();
        server.send_framed("client", &server_hello).unwrap();
        let received_hello = client.receive_framed("server").unwrap().unwrap();
        client_node
            .handle_message(
                "server",
                received_hello,
                &mut client_engine,
                &hasher,
                "miner",
            )
            .unwrap();

        let ping = P2pMessage::Ping(777);
        client.send_framed("server", &ping).unwrap();
        let received = server.receive_framed("client").unwrap();
        assert_eq!(received, Some(ping));

        let pong = P2pMessage::Pong(777);
        server.send_framed("client", &pong).unwrap();
        assert_eq!(client.receive_framed("server").unwrap(), Some(pong));
    }

    #[test]
    fn tcp_transport_rejects_wrong_pinned_tls_fingerprint_during_handshake() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let address = server.local_addr().unwrap();
        let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let wrong_fingerprint = [0xEE; 32];

        std::thread::scope(|scope| {
            let connection = scope.spawn(|| {
                client.connect_peer_with_fingerprint("server", address, Some(wrong_fingerprint))
            });
            while !connection.is_finished() {
                server.accept_incoming().unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(connection.join().unwrap().is_err());
        });

        assert!(server.connections.is_empty());
        assert!(!client.is_connected("server"));
    }

    #[test]
    fn tcp_transport_rejects_forged_hello_fingerprint_and_auth_proof() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let server_fingerprint = server.tls_fingerprint();
        let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        connect_tls_pair(&mut client, "server", &mut server, Some(server_fingerprint));

        let network_id = [0xA1; 32];
        let genesis_hash = [0xA2; 32];
        let mut node = test_node("local", network_id, genesis_hash);
        let mut engine = ChainEngine::new(network_id, 1_000, 125);
        let hasher = MockRandomXHasher;
        let client_fingerprint = client.tls_fingerprint();

        let mut forged_proof =
            authenticated_hello("peer", network_id, genesis_hash, client_fingerprint);
        if let P2pMessage::Hello { auth_proof, .. } = &mut forged_proof {
            *auth_proof = [0xFF; 32];
        }
        client.send_framed("server", &forged_proof).unwrap();
        let inbound_id = server.connections.keys().next().unwrap().clone();
        let received = server.receive_framed(&inbound_id).unwrap().unwrap();
        assert!(matches!(
            node.handle_message("peer", received, &mut engine, &hasher, "miner"),
            Err(P2pError::PeerIdentityMismatch)
        ));

        let forged_fingerprint = authenticated_hello("peer", network_id, genesis_hash, [0xEE; 32]);
        client.send_framed("server", &forged_fingerprint).unwrap();
        assert!(matches!(
            server.receive_framed("peer"),
            Err(P2pError::PeerIdentityMismatch)
        ));
    }

    #[test]
    fn peer_rate_limiter_enforces_window_quota_and_resets() {
        let start = Instant::now();
        let mut limiter = PeerRateLimiter::new(2, Duration::from_millis(1_000), start);

        assert!(limiter.allow_at(start));
        assert!(limiter.allow_at(start + Duration::from_millis(100)));
        assert!(!limiter.allow_at(start + Duration::from_millis(200)));
        assert!(limiter.allow_at(start + Duration::from_millis(1_001)));
    }

    #[test]
    fn tcp_transport_enqueues_with_backpressure_limit() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let server_fingerprint = server.tls_fingerprint();
        connect_tls_pair(&mut client, "server", &mut server, Some(server_fingerprint));

        for seq in 0..MAX_OUTBOUND_QUEUE_PER_PEER {
            assert!(client
                .enqueue_outbound("server", P2pMessage::Ping(seq as u64))
                .unwrap());
        }

        assert!(!client
            .enqueue_outbound("server", P2pMessage::Ping(999_999))
            .unwrap());
        assert_eq!(client.backpressure_drops, 1);
        assert!(client.is_connected("server"));
    }

    #[test]
    fn tcp_transport_rejects_incoming_connections_above_max_peers() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let addr = server.local_addr().unwrap();

        let mut holders = Vec::with_capacity(MAX_PEERS);
        for idx in 0..MAX_PEERS {
            let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
            connect_tls_pair(&mut client, &format!("peer_{idx}"), &mut server, None);
            holders.push(client);
        }
        assert_eq!(server.connections.len(), MAX_PEERS);

        let extra = TcpStream::connect_timeout(&addr, Duration::from_millis(250)).unwrap();
        assert_eq!(server.accept_incoming().unwrap(), 0);
        assert_eq!(server.connections.len(), MAX_PEERS);
        drop(extra);
        drop(holders);
    }

    #[test]
    fn tcp_transport_penalizes_and_bans_peer_on_version_or_frame_violations() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        connect_tls_pair(&mut client, "server", &mut server, None);
        let inbound_connection = server.connections.keys().next().unwrap().clone();

        // Send a frame with an incompatible version.
        let mut bad_version_frame = encode_message(&P2pMessage::Ping(1)).unwrap();
        bad_version_frame[8..12].copy_from_slice(&(PROTOCOL_VERSION + 1).to_le_bytes());
        let stream = client.connections.get_mut("server").unwrap();
        stream.write_all(&bad_version_frame).unwrap();
        stream.flush().unwrap();

        let err = server.receive_framed(&inbound_connection).unwrap_err();
        assert!(matches!(err, P2pError::ProtocolVersionMismatch(_)));
        assert_eq!(
            server.reputations.get(&inbound_connection).unwrap().score,
            PENALTY_VERSION_MISMATCH
        );

        // Accumulate penalties until the temporary ban threshold is reached.
        let banned = server.record_violation(&inbound_connection, MAX_PEER_PENALTY);
        assert!(banned);
        assert!(server
            .send_framed(&inbound_connection, &P2pMessage::Ping(2))
            .is_err());
    }

    #[test]
    fn read_framed_message_rejects_oversized_payload_header() {
        let mut forged_header = [0u8; FRAME_HEADER_SIZE];
        forged_header[..8].copy_from_slice(MESSAGE_MAGIC);
        forged_header[8..12].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        let oversized = MAX_ENCODED_MESSAGE_BYTES + 1;
        forged_header[12..20].copy_from_slice(&oversized.to_le_bytes());

        let mut cursor = std::io::Cursor::new(forged_header);
        let err = read_framed_message(&mut cursor).unwrap_err();
        assert!(matches!(err, P2pError::MessageTooLarge { .. }));
    }
    #[test]
    fn tcp_transport_rejects_non_hello_before_handshake_and_duplicate_peer_id() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();

        let mut unhandshaked = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        connect_tls_pair(&mut unhandshaked, "server", &mut server, None);
        let first_conn = server.connections.keys().next().unwrap().clone();

        unhandshaked
            .send_framed("server", &P2pMessage::Ping(10))
            .unwrap();
        assert!(matches!(
            server.receive_framed(&first_conn),
            Err(P2pError::PeerIdentityMismatch)
        ));
        assert!(!server.is_connected(&first_conn));

        let mut alice = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        connect_tls_pair(&mut alice, "server", &mut server, None);
        let alice_conn = server.connections.keys().next().unwrap().clone();
        alice
            .send_framed(
                "server",
                &authenticated_hello("alice", [1; 32], [2; 32], alice.tls_fingerprint()),
            )
            .unwrap();
        assert!(server.receive_framed(&alice_conn).unwrap().is_some());
        assert!(server.is_connected("alice"));

        let mut impostor = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        connect_tls_pair(&mut impostor, "server", &mut server, None);
        let impostor_conn = server
            .connections
            .keys()
            .find(|id| id.as_str() != "alice")
            .unwrap()
            .clone();
        impostor
            .send_framed(
                "server",
                &authenticated_hello("alice", [1; 32], [2; 32], impostor.tls_fingerprint()),
            )
            .unwrap();
        assert!(matches!(
            server.receive_framed(&impostor_conn),
            Err(P2pError::PeerIdentityMismatch)
        ));
        assert!(server.is_connected("alice"));
    }

    #[test]
    fn tcp_transport_reconnects_peer_after_connection_drop() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let server_fingerprint = server.tls_fingerprint();
        connect_tls_pair(&mut client, "server", &mut server, Some(server_fingerprint));
        let inbound_id = server.connections.keys().next().unwrap().clone();

        // Simula queda/fechamento da conexão atual do cliente e reconexão ao endereço conhecido.
        client.connections.remove("server");
        assert!(!client.is_connected("server"));
        std::thread::scope(|scope| {
            let reconnect = scope.spawn(|| client.reconnect_peer("server"));
            loop {
                if server.accept_incoming().unwrap() > 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            reconnect.join().unwrap().unwrap();
        });
        assert!(client.is_connected("server"));

        client
            .send_framed(
                "server",
                &authenticated_hello(
                    "reconnected_client",
                    [1; 32],
                    [2; 32],
                    client.tls_fingerprint(),
                ),
            )
            .unwrap();
        let reconnect_inbound = server
            .connections
            .keys()
            .find(|id| id.as_str() != inbound_id)
            .unwrap()
            .clone();
        assert!(server.receive_framed(&reconnect_inbound).unwrap().is_some());
    }
    #[test]
    fn mesh_sync_handles_deep_reorg_with_ledger_and_mempool_convergence() {
        let seed = [0xD1; 32];
        let network = [0xD2; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;

        let mut canonical_engine = ChainEngine::new(seed, 1_000, 125);
        let mut alt_engine = ChainEngine::new(seed, 1_000, 125);
        canonical_engine
            .submit_block(genesis.clone(), &hasher, "miner", 0)
            .unwrap();
        alt_engine
            .submit_block(genesis, &hasher, "miner", 0)
            .unwrap();

        // Cadeia local inicial com 5 blocos após o gênesis.
        let mut local_parent = genesis_hash;
        for h in 1..=5 {
            let block = empty_block(&seed, h, local_parent, 1_700_000_000 + h * 120, 150_000);
            local_parent = block.header.structural_digest();
            canonical_engine
                .submit_block(block, &hasher, "miner", 0)
                .unwrap();
        }

        // Cadeia alternativa mais pesada com 10 blocos após o gênesis (reorg profundo de 5+ blocos).
        let mut alt_parent = genesis_hash;
        for h in 1..=10 {
            let block = empty_block(&seed, h, alt_parent, 1_700_000_000 + h * 120, 400_000);
            alt_parent = block.header.structural_digest();
            alt_engine.submit_block(block, &hasher, "miner", 0).unwrap();
        }

        let mut alt_node = test_node("alt_peer", network, genesis_hash);
        let mut local_node = test_node("local_peer", network, genesis_hash);
        let mut mesh = InMemoryMesh::default();
        handshake(
            &mut alt_node,
            &mut local_node,
            &mut alt_engine,
            &mut canonical_engine,
            &mut mesh,
        );
        synchronize(
            &mut alt_node,
            &mut local_node,
            &mut alt_engine,
            &mut canonical_engine,
            &mut mesh,
        );

        assert_eq!(canonical_engine.tip_hash(), alt_engine.tip_hash());
        assert_eq!(
            canonical_engine.current_tip_work(),
            alt_engine.current_tip_work()
        );
        assert!(canonical_engine.state.ledger.balance_of("miner") > 0);
    }

    #[test]
    fn sync_aborts_cleanly_and_preserves_tip_on_corrupted_mid_sync_block() {
        let seed = [0xE5; 32];
        let network = [0xE6; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;

        let mut remote_engine = ChainEngine::new(seed, 1_000, 125);
        let mut local_engine = ChainEngine::new(seed, 1_000, 125);
        remote_engine
            .submit_block(genesis.clone(), &hasher, "miner", 0)
            .unwrap();
        local_engine
            .submit_block(genesis, &hasher, "miner", 0)
            .unwrap();

        let b1 = empty_block(&seed, 1, genesis_hash, 1_700_000_120, 200_000);
        let b1_hash = b1.header.structural_digest();
        let b2 = empty_block(&seed, 2, b1_hash, 1_700_000_240, 200_000);
        remote_engine.submit_block(b1, &hasher, "miner", 0).unwrap();
        remote_engine.submit_block(b2, &hasher, "miner", 0).unwrap();

        let mut remote = test_node("remote", network, genesis_hash);
        let mut local = test_node("local", network, genesis_hash);
        remote
            .handle_message("local", local.hello(), &mut remote_engine, &hasher, "miner")
            .unwrap();
        local
            .handle_message(
                "remote",
                remote.hello(),
                &mut local_engine,
                &hasher,
                "miner",
            )
            .unwrap();

        let status = remote.status(&remote_engine);
        let get_headers = local
            .handle_message("remote", status, &mut local_engine, &hasher, "miner")
            .unwrap()
            .remove(0);
        let headers = remote
            .handle_message(
                "local",
                get_headers.message,
                &mut remote_engine,
                &hasher,
                "miner",
            )
            .unwrap()
            .remove(0);
        let get_blocks = local
            .handle_message(
                "remote",
                headers.message,
                &mut local_engine,
                &hasher,
                "miner",
            )
            .unwrap()
            .remove(0);
        let mut blocks = remote
            .handle_message(
                "local",
                get_blocks.message,
                &mut remote_engine,
                &hasher,
                "miner",
            )
            .unwrap();

        // Corrompe o segundo bloco para simular falha no meio da sincronização.
        if let P2pMessage::BlockData { block, .. } = &mut blocks[1].message {
            block.reward_recipient = "tampered_miner".into();
        }

        local
            .handle_message(
                "remote",
                blocks[0].message.clone(),
                &mut local_engine,
                &hasher,
                "miner",
            )
            .unwrap();
        let err = local
            .handle_message(
                "remote",
                blocks[1].message.clone(),
                &mut local_engine,
                &hasher,
                "miner",
            )
            .unwrap_err();
        assert!(matches!(
            err,
            P2pError::InvalidMessage(_) | P2pError::Chain(_)
        ));
        assert_eq!(local_engine.tip_hash(), Some(genesis_hash));
        assert!(!local.sync.sessions.contains_key("remote"));
    }
    #[test]
    fn node_rpc_recovers_from_corrupted_snapshot_using_persisted_blocks() {
        let base = std::env::temp_dir().join(format!(
            "sul_core_3c_recover_{}_{}",
            std::process::id(),
            1_700_000_999u64
        ));
        let _ = std::fs::remove_dir_all(&base);

        let seed = [0xA1; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;

        let store = crate::persistence::DiskStore::new(&base).unwrap();
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        engine
            .submit_block(genesis.clone(), &hasher, "miner", 0)
            .unwrap();
        store.write_block(&genesis_hash, &genesis).unwrap();

        let mined;
        {
            let mut rpc = crate::rpc_cli::NodeRpc::new(&mut engine, Some(&store));
            mined = rpc
                .mine_block_with_limit(&hasher, "miner", 1_700_000_120, [0xFF; 32], 0, 100_000)
                .unwrap()
                .0;
            rpc.persist_snapshot().unwrap();
        }

        let snapshot_path = base.join("state_snapshot.bin");
        assert!(snapshot_path.exists());
        let mut corrupted = std::fs::read(&snapshot_path).unwrap();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        std::fs::write(&snapshot_path, corrupted).unwrap();

        let reopened_store = crate::persistence::DiskStore::new(&base).unwrap();
        assert!(matches!(
            reopened_store.load_engine_snapshot(),
            Err(crate::persistence::PersistenceError::CorruptedChecksum { .. })
        ));

        let mut untouched_engine = ChainEngine::new([0xCC; 32], 1_000, 125);
        {
            let mut rpc =
                crate::rpc_cli::NodeRpc::new(&mut untouched_engine, Some(&reopened_store));
            assert!(matches!(
                rpc.load_snapshot(),
                Err(crate::rpc_cli::RpcError::Persistence(
                    crate::persistence::PersistenceError::CorruptedChecksum { .. }
                ))
            ));
            assert_eq!(rpc.engine.genesis_seed, [0xCC; 32]);
            assert_eq!(rpc.engine.tip_hash(), None);
        }

        let persisted_genesis = reopened_store.read_block(&genesis_hash).unwrap();
        let persisted_tip = reopened_store.read_block(&mined.hash).unwrap();
        let mut recovered_engine = ChainEngine::new(seed, 1_000, 125);
        recovered_engine
            .submit_block(persisted_genesis, &hasher, "miner", 0)
            .unwrap();
        recovered_engine
            .submit_block(persisted_tip, &hasher, "miner", 0)
            .unwrap();
        assert_eq!(recovered_engine.tip_hash(), Some(mined.hash));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mesh_sync_converges_across_multiple_header_and_block_batches() {
        let seed = [0xB1; 32];
        let network = [0xB2; 32];
        let genesis = empty_block(&seed, 0, [0; 32], 1_700_000_000, 100_000);
        let genesis_hash = genesis.header.structural_digest();
        let hasher = MockRandomXHasher;

        let mut remote_engine = ChainEngine::new(seed, 1_000, 125);
        let mut local_engine = ChainEngine::new(seed, 1_000, 125);
        remote_engine
            .submit_block(genesis.clone(), &hasher, "miner", 0)
            .unwrap();
        local_engine
            .submit_block(genesis, &hasher, "miner", 0)
            .unwrap();

        // Exceeds one header/block batch and exercises retarget validation.
        let mut parent = genesis_hash;
        let mut target = [0xFF; 32];
        for h in 1..=70 {
            let timestamp = 1_700_000_000 + h * 120;
            if h == DIFFICULTY_RETARGET_WINDOW_BLOCKS {
                target = retarget_difficulty_with_window(
                    &target,
                    DIFFICULTY_RETARGET_WINDOW_BLOCKS,
                    1_700_000_000,
                    timestamp - 120,
                );
            }
            let block = empty_block_with_target(&seed, h, parent, timestamp, target, 200_000);
            parent = block.header.structural_digest();
            remote_engine
                .submit_block(block, &hasher, "miner", 0)
                .unwrap();
        }

        let mut remote = test_node("remote_batch", network, genesis_hash);
        let mut local = test_node("local_batch", network, genesis_hash);
        let mut mesh = InMemoryMesh::default();
        handshake(
            &mut remote,
            &mut local,
            &mut remote_engine,
            &mut local_engine,
            &mut mesh,
        );
        synchronize(
            &mut remote,
            &mut local,
            &mut remote_engine,
            &mut local_engine,
            &mut mesh,
        );

        assert_eq!(local_engine.tip_hash(), remote_engine.tip_hash());
        assert_eq!(
            local_engine.current_tip_work(),
            remote_engine.current_tip_work()
        );
    }
    #[test]
    fn tcp_transport_handles_concurrent_peers_under_burst_load() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();

        let mut clients = Vec::new();
        let server_fingerprint = server.tls_fingerprint();
        for idx in 0..4 {
            let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
            connect_tls_pair(&mut client, "server", &mut server, Some(server_fingerprint));
            let conn_id = server
                .connections
                .keys()
                .find(|k| !server.authenticated_peers.contains(*k))
                .unwrap()
                .clone();
            let peer_label = format!("peer_{idx}");
            client
                .send_framed(
                    "server",
                    &P2pMessage::Hello {
                        network_id: [1; 32],
                        genesis_hash: [2; 32],
                        peer_id: peer_label.clone(),
                        tls_fingerprint: client.tls_identity.fingerprint,
                        auth_proof: compute_hello_proof_with_suite(
                            CryptoSuite::Blake3V1,
                            &[1; 32],
                            &[1; 32],
                            &[2; 32],
                            &peer_label,
                            &client.tls_identity.fingerprint,
                        ),
                        crypto_suite: CryptoSuite::Blake3V1.as_code(),
                    },
                )
                .unwrap();
            let _ = server.receive_framed(&conn_id).unwrap();
            clients.push((peer_label, client));
        }

        assert_eq!(server.authenticated_peers.len(), 4);

        for (peer_label, client) in &mut clients {
            for seq in 0..5u64 {
                client
                    .send_framed("server", &P2pMessage::Ping(seq))
                    .unwrap();
            }
            let mut received = 0usize;
            for _ in 0..5 {
                if server.receive_framed(peer_label).unwrap().is_some() {
                    received += 1;
                }
            }
            assert!(received >= 1);
        }
    }
    #[test]
    fn peer_auth_keys_are_domain_separated_and_support_a_shared_secret() {
        let network = [1; 32];
        let genesis = [2; 32];
        let alice = test_node("alice", network, genesis);
        let bob = test_node("bob", network, genesis);
        assert_ne!(alice.peer_auth_key, network);
        assert_ne!(alice.peer_auth_key, bob.peer_auth_key);

        let secret = [7; 32];
        let alice = alice.with_peer_auth_key(secret);
        let mut bob = bob.with_peer_auth_key(secret);
        let mut engine = ChainEngine::new(network, 1_000, 125);
        assert!(bob
            .handle_message(
                "alice",
                alice.hello(),
                &mut engine,
                &MockRandomXHasher,
                "miner"
            )
            .is_ok());
        let mut wrong = test_node("wrong", network, genesis).with_peer_auth_key([8; 32]);
        assert!(matches!(
            wrong.handle_message(
                "alice",
                alice.hello(),
                &mut engine,
                &MockRandomXHasher,
                "miner"
            ),
            Err(P2pError::PeerIdentityMismatch)
        ));
    }

    #[test]
    fn hello_enforces_configured_fingerprint() {
        let network = [1; 32];
        let genesis = [2; 32];
        let fingerprint = [3; 32];
        let alice = test_node("alice", network, genesis).with_tls_fingerprint(fingerprint);
        let mut engine = ChainEngine::new(network, 1_000, 125);
        let mut bob =
            test_node("bob", network, genesis).with_pinned_fingerprint("alice", fingerprint);
        assert!(bob
            .handle_message(
                "alice",
                alice.hello(),
                &mut engine,
                &MockRandomXHasher,
                "miner"
            )
            .is_ok());
        let mut bob = test_node("bob", network, genesis).with_pinned_fingerprint("alice", [4; 32]);
        assert!(matches!(
            bob.handle_message(
                "alice",
                alice.hello(),
                &mut engine,
                &MockRandomXHasher,
                "miner"
            ),
            Err(P2pError::PeerIdentityMismatch)
        ));
        assert!(bob.peer_summary("alice").is_none());
        let mut bob =
            test_node("bob", network, genesis).with_pinned_fingerprint("carol", fingerprint);
        assert!(matches!(
            bob.handle_message(
                "alice",
                alice.hello(),
                &mut engine,
                &MockRandomXHasher,
                "miner"
            ),
            Err(P2pError::PeerIdentityMismatch)
        ));
    }

    #[test]
    fn partial_frames_survive_would_block_and_timeout() {
        struct PartialReader {
            frame: Vec<u8>,
            position: usize,
            available: usize,
            error: std::io::ErrorKind,
        }
        impl Read for PartialReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.position == self.available {
                    return Err(self.error.into());
                }
                let count = buf.len().min(self.available - self.position);
                buf[..count].copy_from_slice(&self.frame[self.position..self.position + count]);
                self.position += count;
                Ok(count)
            }
        }

        let message = P2pMessage::Ping(42);
        let mut reader = PartialReader {
            frame: encode_message(&message).unwrap(),
            position: 0,
            available: 10,
            error: std::io::ErrorKind::WouldBlock,
        };
        let mut buffer = Vec::new();
        assert_eq!(
            read_available_frame(&mut reader, &mut buffer).unwrap(),
            None
        );
        reader.available = FRAME_HEADER_SIZE + 1;
        reader.error = std::io::ErrorKind::TimedOut;
        assert_eq!(
            read_available_frame(&mut reader, &mut buffer).unwrap(),
            None
        );
        reader.available = reader.frame.len();
        assert_eq!(
            read_available_frame(&mut reader, &mut buffer).unwrap(),
            Some(message)
        );
        assert!(buffer.is_empty());
    }

    #[test]
    fn incoming_pinned_fingerprint_rejects_other_certificates() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        server.pin_peer_fingerprint("alice", [9; 32]);
        connect_tls_pair(&mut client, "server", &mut server, None);
        let incoming = server.connections.keys().next().unwrap().clone();
        client
            .send_framed(
                "server",
                &authenticated_hello("alice", [1; 32], [2; 32], client.tls_fingerprint()),
            )
            .unwrap();
        assert!(matches!(
            server.receive_framed(&incoming),
            Err(P2pError::PeerIdentityMismatch)
        ));
        assert!(!server.is_connected("alice"));
    }

    #[test]
    fn idle_incoming_tls_handshake_does_not_block_accept() {
        let mut server = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 2_000).unwrap();
        let _idle = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let started = Instant::now();
        assert_eq!(server.accept_incoming().unwrap(), 0);
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(server.pending_incoming.len(), 1);
        let mut client = TcpPeerTransport::bind("127.0.0.1:0".parse().unwrap(), 250).unwrap();
        connect_tls_pair(&mut client, "server", &mut server, None);
        assert_eq!(server.connected_peers().len(), 1);
    }
}
