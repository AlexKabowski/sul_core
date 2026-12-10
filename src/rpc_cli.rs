use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::antispam::{solve_micro_pow, AntiSpamChallenge};
use crate::chain_engine::{
    compute_block_merkle_root, Block, ChainEngine, ChainEngineError, MAX_BLOCK_TXS,
};
use crate::chain_state::{HybridBlockReport, HybridChainError, HybridTx};
use crate::ledger::{account_id_from_secret, parse_signing_key, TransferTx};
use crate::monetary::OCCUPANCY_SCALE;
use crate::p2p::{
    P2pError, P2pNode, TcpPeerTransport, DEFAULT_TCP_TIMEOUT_MS, MAX_GLOBAL_MSGS_PER_TICK,
    PENALTY_INVALID_DATA, PENALTY_PROTOCOL_VIOLATION, PENALTY_RATE_LIMIT,
};
use crate::params::ATOMIC_UNITS_PER_DNK;
use crate::persistence::{DiskStore, PersistenceError};
use crate::pow_randomx::{
    BlockHeader, ChainWork, ConsensusError, Hash256, RandomXHasher, RealRandomXHasher,
};
use crate::privacy::verify_confidential_tx_against_outputs;

pub const DEFAULT_DATA_DIRECTORY: &str = ".sul-node";
pub const DEFAULT_GENESIS_SEED: Hash256 = [0x53; 32];
pub const DEFAULT_INITIAL_SUPPLY_DNK: u128 = 1_000;
pub const DEFAULT_INITIAL_SUPPLY_SUL: u128 = DEFAULT_INITIAL_SUPPLY_DNK;
pub const DEFAULT_INITIAL_EMISSION_BPS: u128 = 125;
pub const DEFAULT_OCCUPANCY_PPM: u128 = 500_000;
pub const DEFAULT_MAX_NONCE_ATTEMPTS: u64 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    pub height: Option<u64>,
    pub tip_hash: Option<Hash256>,
    pub chainwork: ChainWork,
    pub total_supply_atomic: u128,
    pub miner_reward_pool_atomic: u128,
    pub mempool_len: usize,
    pub valid_output_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalanceInfo {
    pub atomic_units: u128,
    pub dnk: String,
    pub sul: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinedBlock {
    pub hash: Hash256,
    pub height: u64,
    pub chainwork: ChainWork,
    pub transaction_count: usize,
}

#[derive(Debug)]
pub enum RpcError {
    InvalidArgument(String),
    MissingStore,
    Chain(ChainEngineError),
    Hybrid(HybridChainError),
    Consensus(ConsensusError),
    Persistence(PersistenceError),
    P2p(String),
    Hasher(String),
    MiningFailed(String),
}

impl fmt::Display for RpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(message) => write!(formatter, "invalid argument: {message}"),
            Self::MissingStore => write!(formatter, "no disk store is configured"),
            Self::Chain(error) => write!(formatter, "chain operation failed: {error}"),
            Self::Hybrid(error) => write!(formatter, "transaction operation failed: {error}"),
            Self::Consensus(error) => write!(formatter, "consensus operation failed: {error}"),
            Self::Persistence(error) => write!(formatter, "persistence operation failed: {error}"),
            Self::P2p(error) => write!(formatter, "P2P operation failed: {error}"),
            Self::Hasher(error) => write!(formatter, "RandomX hasher failed: {error}"),
            Self::MiningFailed(message) => write!(formatter, "mining failed: {message}"),
        }
    }
}

impl std::error::Error for RpcError {}

impl From<ChainEngineError> for RpcError {
    fn from(error: ChainEngineError) -> Self {
        Self::Chain(error)
    }
}

impl From<HybridChainError> for RpcError {
    fn from(error: HybridChainError) -> Self {
        Self::Hybrid(error)
    }
}

impl From<ConsensusError> for RpcError {
    fn from(error: ConsensusError) -> Self {
        Self::Consensus(error)
    }
}

impl From<PersistenceError> for RpcError {
    fn from(error: PersistenceError) -> Self {
        Self::Persistence(error)
    }
}

/// Typed local RPC operations over chain state and optional disk persistence.
pub struct NodeRpc<'a> {
    pub engine: &'a mut ChainEngine,
    pub store: Option<&'a DiskStore>,
}

impl<'a> NodeRpc<'a> {
    pub fn new(engine: &'a mut ChainEngine, store: Option<&'a DiskStore>) -> Self {
        Self { engine, store }
    }

    pub fn status(&self) -> NodeStatus {
        NodeStatus {
            height: self.engine.tip_header().map(|header| header.height),
            tip_hash: self.engine.tip_hash(),
            chainwork: self.engine.current_tip_work(),
            total_supply_atomic: self.engine.state.monetary.total_supply,
            miner_reward_pool_atomic: self.engine.state.monetary.miner_reward_pool,
            mempool_len: self.engine.mempool.len(),
            valid_output_count: self.engine.state.valid_outputs.len(),
        }
    }

    pub fn balance_atomic(&self, account: &str) -> u128 {
        self.engine.state.ledger.balance_of(account)
    }

    pub fn balance(&self, account: &str) -> BalanceInfo {
        let atomic_units = self.balance_atomic(account);
        BalanceInfo {
            atomic_units,
            dnk: format_dnk(atomic_units),
            sul: format_dnk(atomic_units),
        }
    }

    pub fn submit_tx(&mut self, tx: HybridTx) -> Result<Hash256, RpcError> {
        if let HybridTx::Transparent { tx, .. } = &tx {
            if !tx.verify_authorization() {
                return Err(RpcError::Chain(
                    ChainEngineError::InvalidTransparentAuthorization,
                ));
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
                &self.engine.state.spent_key_images,
                &self.engine.state.valid_outputs,
                challenge.occupancy_ppm,
            )
            .map_err(|error| {
                RpcError::Chain(ChainEngineError::Chain(HybridChainError::Privacy(error)))
            })?;
        }
        let recent = self.engine.recent_block_hashes();
        self.engine
            .mempool
            .insert_tx(tx, &recent)
            .map_err(RpcError::Chain)
    }

    pub fn mine_block<H: RandomXHasher>(
        &mut self,
        miner_id: &str,
        timestamp: u64,
        difficulty_target: Hash256,
        occupancy_ppm: u128,
        hasher: &H,
    ) -> Result<MinedBlock, RpcError> {
        self.mine_block_with_limit(
            hasher,
            miner_id,
            timestamp,
            difficulty_target,
            occupancy_ppm,
            DEFAULT_MAX_NONCE_ATTEMPTS,
        )
        .map(|(mined, _)| mined)
    }

    pub fn mine_block_with_limit<H: RandomXHasher>(
        &mut self,
        hasher: &H,
        miner_id: &str,
        timestamp: u64,
        difficulty_target: Hash256,
        occupancy_ppm: u128,
        max_nonce_attempts: u64,
    ) -> Result<(MinedBlock, HybridBlockReport), RpcError> {
        if miner_id.trim().is_empty() {
            return Err(RpcError::InvalidArgument(
                "miner ID must not be empty".into(),
            ));
        }
        if occupancy_ppm > OCCUPANCY_SCALE {
            return Err(RpcError::InvalidArgument(format!(
                "occupancy must be at most {OCCUPANCY_SCALE} ppm"
            )));
        }
        if max_nonce_attempts == 0 {
            return Err(RpcError::InvalidArgument(
                "max nonce attempts must be greater than zero".into(),
            ));
        }

        let (height, prev_block_hash) = match self.engine.tip_header() {
            Some(parent) => (
                parent
                    .height
                    .checked_add(1)
                    .ok_or_else(|| RpcError::InvalidArgument("block height overflow".into()))?,
                self.engine.tip_hash().expect("tip header has a tip hash"),
            ),
            None => (0, [0; 32]),
        };
        let reward_recipient = miner_id.to_string();
        let previous_mempool = self.engine.mempool.clone();
        let txs = self.engine.mempool.drain_for_block(MAX_BLOCK_TXS);
        let mut header = BlockHeader {
            version: 1,
            height,
            prev_block_hash,
            merkle_root: compute_block_merkle_root(&txs, &reward_recipient, occupancy_ppm),
            timestamp,
            difficulty_target,
            nonce: 0,
        };

        let mut found_nonce = false;
        for _ in 0..max_nonce_attempts {
            match header.verify_pow(hasher, &self.engine.genesis_seed) {
                Ok(_) => {
                    found_nonce = true;
                    break;
                }
                Err(ConsensusError::HashAboveTarget { .. }) => {
                    let Some(next_nonce) = header.nonce.checked_add(1) else {
                        self.engine.mempool = previous_mempool;
                        return Err(RpcError::MiningFailed("nonce space exhausted".into()));
                    };
                    header.nonce = next_nonce;
                }
                Err(error) => {
                    self.engine.mempool = previous_mempool;
                    return Err(RpcError::Consensus(error));
                }
            }
        }
        if !found_nonce {
            self.engine.mempool = previous_mempool;
            return Err(RpcError::MiningFailed(
                "no valid nonce found within the attempt limit".into(),
            ));
        }

        let block = Block {
            header,
            reward_recipient,
            txs,
        };
        let report = match self.engine.submit_block(
            block.clone(),
            hasher,
            miner_id.to_string(),
            occupancy_ppm,
        ) {
            Ok(report) => report,
            Err(error) => {
                self.engine.mempool = previous_mempool;
                return Err(error.into());
            }
        };

        if let Some(store) = self.store {
            if let Err(error) = store.write_block(&report.block_hash, &block) {
                return Err(error.into());
            }
            if let Err(error) = store.save_engine_snapshot(self.engine) {
                return Err(error.into());
            }
        }

        let chainwork = self
            .engine
            .stored_block_info(&report.block_hash)
            .expect("successfully submitted block is stored")
            .chainwork;
        Ok((
            MinedBlock {
                hash: report.block_hash,
                height,
                chainwork,
                transaction_count: report.transparent_applied + report.confidential_applied,
            },
            report,
        ))
    }

    pub fn save_snapshot(&self) -> Result<(), RpcError> {
        self.store
            .ok_or(RpcError::MissingStore)?
            .save_engine_snapshot(self.engine)?;
        Ok(())
    }

    pub fn load_snapshot(&mut self) -> Result<(), RpcError> {
        *self.engine = self
            .store
            .ok_or(RpcError::MissingStore)?
            .load_engine_snapshot()?;
        Ok(())
    }

    pub fn persist_snapshot(&self) -> Result<(), RpcError> {
        if let Some(store) = self.store {
            store.save_engine_snapshot(self.engine)?;
        }
        Ok(())
    }
}

/// Runs a CLI command against an initialized node, primarily for tests and embedding.
pub fn run_cli_args<H: RandomXHasher>(
    args: &[String],
    rpc: &mut NodeRpc<'_>,
    hasher: &H,
) -> Result<String, RpcError> {
    let command = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| RpcError::InvalidArgument(usage()))?;

    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(command_usage(command));
    }

    let options = parse_options(&args[1..])?;

    match command {
        "status" => {
            reject_unknown_options(&options, &[])?;
            let status = rpc.status();
            Ok(format!(
                "height={}\ntip_hash={}\nchainwork={}\ntotal_supply_atomic={}\nminer_reward_pool_atomic={}\nmempool_size={}\nvalid_outputs={}",
                status.height.map_or_else(|| "none".into(), |height| height.to_string()),
                status.tip_hash.map_or_else(|| "none".into(), |hash| hex_hash(&hash)),
                status.chainwork,
                status.total_supply_atomic,
                status.miner_reward_pool_atomic,
                status.mempool_len,
                status.valid_output_count
            ))
        }
        "balance" => {
            reject_unknown_options(&options, &["account"])?;
            let account = required_option(&options, "account")?;
            if account.trim().is_empty() {
                return Err(RpcError::InvalidArgument(
                    "account must not be empty".into(),
                ));
            }
            let balance = rpc.balance(account);
            Ok(format!(
                "account={account}\nbalance_dnk={}\nbalance_atomic={}",
                balance.dnk, balance.atomic_units
            ))
        }
        "send" => {
            reject_unknown_options(
                &options,
                &[
                    "from",
                    "to",
                    "amount-dnk",
                    "amount-sul",
                    "occupancy-ppm",
                    "secret-key",
                ],
            )?;
            let from = required_option(&options, "from")?.to_string();
            let to = required_option(&options, "to")?.to_string();
            if from.trim().is_empty() || to.trim().is_empty() {
                return Err(RpcError::InvalidArgument(
                    "--from and --to must not be empty".into(),
                ));
            }
            let amount_value = options
                .get("amount-dnk")
                .or_else(|| options.get("amount-sul"))
                .ok_or_else(|| {
                    RpcError::InvalidArgument("missing required option --amount-dnk".into())
                })?;
            let amount_atomic = parse_dnk_amount(amount_value)?;
            let occupancy_ppm = optional_u128(&options, "occupancy-ppm", DEFAULT_OCCUPANCY_PPM)?;
            if occupancy_ppm > OCCUPANCY_SCALE {
                return Err(RpcError::InvalidArgument(format!(
                    "occupancy must be at most {OCCUPANCY_SCALE} ppm"
                )));
            }
            let secret_key = parse_signing_key(required_option(&options, "secret-key")?)
                .map_err(|error| RpcError::InvalidArgument(error.to_string()))?;
            if account_id_from_secret(&secret_key)
                .map_err(|error| RpcError::InvalidArgument(error.to_string()))?
                != from
            {
                return Err(RpcError::InvalidArgument(
                    "--from does not match the supplied signing key".into(),
                ));
            }
            let transfer = TransferTx::signed(&secret_key, to, amount_atomic)
                .map_err(|error| RpcError::InvalidArgument(error.to_string()))?;
            let challenge = AntiSpamChallenge {
                prev_block_hash: rpc.engine.tip_hash().unwrap_or([0; 32]),
                tx_digest: transfer.digest(),
                amount_atomic,
                occupancy_ppm,
            };
            let tx = HybridTx::Transparent {
                nonce: solve_micro_pow(&challenge),
                challenge,
                tx: transfer,
            };
            let digest = rpc.submit_tx(tx)?;
            rpc.persist_snapshot()?;
            Ok(format!("transaction={}", hex_hash(&digest)))
        }
        "mine" => {
            reject_unknown_options(
                &options,
                &[
                    "miner",
                    "occupancy-ppm",
                    "target",
                    "timestamp",
                    "max-nonce-attempts",
                ],
            )?;
            let miner = required_option(&options, "miner")?;
            let occupancy_ppm = optional_u128(&options, "occupancy-ppm", DEFAULT_OCCUPANCY_PPM)?;
            let target = match options.get("target") {
                Some(value) => parse_hash(value)?,
                None => rpc
                    .engine
                    .expected_next_difficulty_target()
                    .map_err(RpcError::Chain)?,
            };
            let timestamp = match options.get("timestamp") {
                Some(value) => Some(value.parse::<u64>().map_err(|error| {
                    RpcError::InvalidArgument(format!("invalid timestamp: {error}"))
                })?),
                None => None,
            };
            let timestamp = match timestamp {
                Some(timestamp) => timestamp,
                None => unix_timestamp()?,
            };
            let max_attempts = options
                .get("max-nonce-attempts")
                .map(|value| {
                    value.parse::<u64>().map_err(|error| {
                        RpcError::InvalidArgument(format!("invalid max nonce attempts: {error}"))
                    })
                })
                .transpose()?
                .unwrap_or(DEFAULT_MAX_NONCE_ATTEMPTS);
            let (mined, report) = rpc.mine_block_with_limit(
                hasher,
                miner,
                timestamp,
                target,
                occupancy_ppm,
                max_attempts,
            )?;
            Ok(format!(
                "height={}\nhash={}\nchainwork={}\ntransactions={}\nrejected_spam={}\nblock_emission_atomic={}\nnew_supply_atomic={}",
                mined.height,
                hex_hash(&mined.hash),
                mined.chainwork,
                mined.transaction_count,
                report.rejected_spam,
                report.summary.block_emission,
                report.summary.new_supply
            ))
        }
        "snapshot" => {
            reject_unknown_options(&options, &[])?;
            rpc.save_snapshot()?;
            Ok("snapshot_saved=true".into())
        }
        _ => Err(RpcError::InvalidArgument(usage())),
    }
}

/// Loads local state or initializes a development chain, then executes one CLI command.
pub fn run_node_cli(args: &[String]) -> Result<String, RpcError> {
    if args == ["help"] || args == ["--help"] || args == ["-h"] {
        return Ok(usage());
    }
    let (command_args, data_directory) = take_data_directory(args)?;
    if command_args.first().map(String::as_str) == Some("run") {
        if command_args
            .iter()
            .any(|arg| arg == "--help" || arg == "-h")
        {
            return Ok(command_usage("run"));
        }
        return run_p2p_daemon(&command_args[1..], data_directory);
    }
    let store = DiskStore::new(data_directory)?;
    let mut engine = match store.load_engine_snapshot() {
        Ok(engine) => engine,
        Err(PersistenceError::MissingFile(_)) => ChainEngine::new(
            DEFAULT_GENESIS_SEED,
            DEFAULT_INITIAL_SUPPLY_DNK,
            DEFAULT_INITIAL_EMISSION_BPS,
        ),
        Err(error) => return Err(RpcError::Persistence(error)),
    };
    let hasher = RealRandomXHasher::new(&engine.genesis_seed).map_err(RpcError::Hasher)?;
    let mut rpc = NodeRpc::new(&mut engine, Some(&store));
    run_cli_args(&command_args, &mut rpc, &hasher)
}

struct ReconnectState {
    last_attempt: Instant,
    backoff_secs: u64,
}

impl ReconnectState {
    fn new(now: Instant) -> Self {
        Self {
            last_attempt: now,
            backoff_secs: 1,
        }
    }

    fn can_retry(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_attempt) >= Duration::from_secs(self.backoff_secs)
    }

    fn record_attempt(&mut self, now: Instant) {
        self.last_attempt = now;
        self.backoff_secs = self.backoff_secs.saturating_mul(2).min(30);
    }

    fn reset(&mut self) {
        self.backoff_secs = 1;
    }
}

fn queue_message(transport: &mut TcpPeerTransport, peer_id: &str, message: crate::p2p::P2pMessage) {
    match transport.enqueue_outbound(peer_id, message) {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("Outbound queue full for peer {peer_id}; applying backpressure drop");
        }
        Err(error) => {
            eprintln!("Failed to enqueue outbound message for peer {peer_id}: {error}");
        }
    }
}

fn run_p2p_daemon(args: &[String], data_directory: PathBuf) -> Result<String, RpcError> {
    let options = parse_options(args)?;
    reject_unknown_options(&options, &["listen", "peer-id", "peers"])?;
    let listen = options
        .get("listen")
        .map(String::as_str)
        .unwrap_or("0.0.0.0:8333");
    let listen_addr = listen
        .parse::<SocketAddr>()
        .map_err(|error| RpcError::InvalidArgument(format!("invalid listen address: {error}")))?;
    let peer_specs = parse_peer_specs(options.get("peers").map(String::as_str).unwrap_or(""))?;

    let store = DiskStore::new(data_directory)?;
    let mut engine = match store.load_engine_snapshot() {
        Ok(engine) => engine,
        Err(PersistenceError::MissingFile(_)) => ChainEngine::new(
            DEFAULT_GENESIS_SEED,
            DEFAULT_INITIAL_SUPPLY_DNK,
            DEFAULT_INITIAL_EMISSION_BPS,
        ),
        Err(error) => return Err(RpcError::Persistence(error)),
    };
    let genesis_hash = engine.canonical_hashes().first().copied().ok_or_else(|| {
        RpcError::InvalidArgument(
            "cannot start P2P before the local chain contains a genesis block".into(),
        )
    })?;
    let hasher = RealRandomXHasher::new(&engine.genesis_seed).map_err(RpcError::Hasher)?;
    let mut transport =
        TcpPeerTransport::bind(listen_addr, DEFAULT_TCP_TIMEOUT_MS).map_err(p2p_error)?;
    let peer_id = required_option(&options, "peer-id")?.trim().to_string();
    if peer_id.trim().is_empty() {
        return Err(RpcError::InvalidArgument(
            "--peer-id must not be empty".into(),
        ));
    }
    if peer_specs.iter().any(|(id, _)| id == &peer_id) {
        return Err(RpcError::InvalidArgument(
            "--peer-id must differ from every configured peer ID".into(),
        ));
    }

    let mut node = P2pNode::new(peer_id.clone(), engine.genesis_seed, genesis_hash)
        .with_tls_fingerprint(transport.tls_fingerprint())
        .with_store(store);
    for (remote_id, address) in &peer_specs {
        match transport.connect_peer(remote_id.clone(), *address) {
            Ok(()) => queue_message(&mut transport, remote_id, node.hello()),
            Err(error) => eprintln!("Could not connect to peer {remote_id}: {error}"),
        }
    }

    let mut reconnect_states = HashMap::<String, ReconnectState>::new();
    let mut logged_peers = HashSet::new();
    println!(
        "P2P node {peer_id} listening on {}; Ctrl+C to stop",
        transport.local_addr().map_err(p2p_error)?
    );

    loop {
        let peers_before_accept: std::collections::HashSet<_> =
            transport.connected_peers().into_iter().collect();
        transport.accept_incoming().map_err(p2p_error)?;
        for accepted_peer in transport.connected_peers() {
            if !peers_before_accept.contains(&accepted_peer) {
                queue_message(&mut transport, &accepted_peer, node.hello());
            }
        }

        let mut processed_in_tick = 0;
        for transport_peer in transport.connected_peers() {
            if processed_in_tick >= MAX_GLOBAL_MSGS_PER_TICK {
                break;
            }
            if !transport.check_and_record_rate_limit(&transport_peer) {
                let banned = transport.record_violation(&transport_peer, PENALTY_RATE_LIMIT);
                eprintln!("Rate limit exceeded for peer {transport_peer} (banned={banned})");
                continue;
            }
            match transport.receive_framed(&transport_peer) {
                Ok(Some(message)) => {
                    processed_in_tick += 1;
                    let remote_id = match &message {
                        crate::p2p::P2pMessage::Hello { peer_id, .. } => peer_id.clone(),
                        _ => transport_peer.clone(),
                    };
                    let is_hello = matches!(&message, crate::p2p::P2pMessage::Hello { .. });
                    match node.handle_message(&remote_id, message, &mut engine, &hasher, "miner") {
                        Ok(outbound) => {
                            if is_hello && logged_peers.insert(remote_id.to_string()) {
                                if let Some(peer) = node.peer_summary(&remote_id) {
                                    println!(
                                        "Connected peer {} at height {}; {} peer(s) active",
                                        peer.id,
                                        peer.tip_height,
                                        node.active_peer_count()
                                    );
                                }
                            }
                            for packet in outbound {
                                queue_message(&mut transport, &packet.to, packet.message);
                            }
                        }
                        Err(error) => {
                            let points = match &error {
                                P2pError::InvalidTransaction(_) | P2pError::Chain(_) => {
                                    PENALTY_INVALID_DATA
                                }
                                _ => PENALTY_PROTOCOL_VIOLATION,
                            };
                            let banned = transport.record_violation(&remote_id, points);
                            eprintln!(
                                "Rejected message from peer {remote_id} (banned={banned}): {error}"
                            );
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => eprintln!("P2P receive failed for {transport_peer}: {error}"),
            }
        }

        for transport_peer in transport.connected_peers() {
            if let Err(error) = transport.flush_outbound(&transport_peer) {
                eprintln!("Outbound flush failed for peer {transport_peer}: {error}");
            }
        }

        let now = Instant::now();
        for (remote_id, _) in &peer_specs {
            if transport.is_connected(remote_id) {
                if let Some(state) = reconnect_states.get_mut(remote_id) {
                    state.reset();
                }
                continue;
            }
            let should_retry = reconnect_states
                .get(remote_id)
                .map_or(true, |state| state.can_retry(now));
            if should_retry {
                let state = reconnect_states
                    .entry(remote_id.clone())
                    .or_insert_with(|| ReconnectState::new(now));
                state.record_attempt(now);
                match transport.reconnect_peer(remote_id) {
                    Ok(()) => {
                        state.reset();
                        queue_message(&mut transport, remote_id, node.hello());
                    }
                    Err(error) => eprintln!(
                        "Could not reconnect to peer {remote_id} (next backoff {}s): {error}",
                        state.backoff_secs
                    ),
                }
            }
        }

        thread::sleep(Duration::from_millis(25));
    }
}

fn parse_peer_specs(value: &str) -> Result<Vec<(String, SocketAddr)>, RpcError> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut seen_ids = HashSet::new();
    value
        .split(',')
        .map(|entry| {
            let (peer_id, address) = entry.split_once('@').ok_or_else(|| {
                RpcError::InvalidArgument(
                    "each --peers entry must use the format <ID>@<ADDRESS>".into(),
                )
            })?;
            if peer_id.trim().is_empty() {
                return Err(RpcError::InvalidArgument(
                    "peer ID in --peers must not be empty".into(),
                ));
            }
            let peer_id = peer_id.trim();
            if !seen_ids.insert(peer_id.to_string()) {
                return Err(RpcError::InvalidArgument(format!(
                    "duplicate peer ID in --peers: {peer_id}"
                )));
            }
            let address = address.parse::<SocketAddr>().map_err(|error| {
                RpcError::InvalidArgument(format!("invalid peer address: {error}"))
            })?;
            Ok((peer_id.to_string(), address))
        })
        .collect()
}

fn p2p_error(error: P2pError) -> RpcError {
    RpcError::P2p(error.to_string())
}

fn parse_options(args: &[String]) -> Result<HashMap<String, String>, RpcError> {
    if args.len() % 2 != 0 {
        return Err(RpcError::InvalidArgument(
            "options must be supplied as --name value pairs".into(),
        ));
    }
    let mut options = HashMap::new();
    for pair in args.chunks_exact(2) {
        let name = pair[0].strip_prefix("--").ok_or_else(|| {
            RpcError::InvalidArgument(format!("expected option, got {}", pair[0]))
        })?;
        if name.is_empty() || options.insert(name.to_string(), pair[1].clone()).is_some() {
            return Err(RpcError::InvalidArgument(format!(
                "empty or duplicate option: --{name}"
            )));
        }
    }
    Ok(options)
}

fn reject_unknown_options(
    options: &HashMap<String, String>,
    allowed: &[&str],
) -> Result<(), RpcError> {
    if let Some(name) = options
        .keys()
        .find(|name| !allowed.contains(&name.as_str()))
    {
        return Err(RpcError::InvalidArgument(format!(
            "unknown option: --{name}"
        )));
    }
    Ok(())
}

fn required_option<'a>(
    options: &'a HashMap<String, String>,
    name: &str,
) -> Result<&'a str, RpcError> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| RpcError::InvalidArgument(format!("missing required option --{name}")))
}

fn optional_u128(
    options: &HashMap<String, String>,
    name: &str,
    default: u128,
) -> Result<u128, RpcError> {
    options
        .get(name)
        .map(|value| {
            value.parse().map_err(|error| {
                RpcError::InvalidArgument(format!("invalid --{name} value: {error}"))
            })
        })
        .unwrap_or(Ok(default))
}

fn parse_dnk_amount(value: &str) -> Result<u128, RpcError> {
    let mut parts = value.split('.');
    let whole = parts.next().unwrap_or_default();
    let fraction = parts.next();
    if parts.next().is_some()
        || whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.map_or(false, |digits| {
            digits.is_empty()
                || digits.len() > 8
                || !digits.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return Err(RpcError::InvalidArgument(
            "amount must be a non-negative DNK decimal with at most 8 fractional digits".into(),
        ));
    }
    let whole = whole
        .parse::<u128>()
        .map_err(|error| RpcError::InvalidArgument(format!("invalid DNK amount: {error}")))?;
    let fractional = fraction
        .map(|digits| {
            format!("{digits:0<8}").parse::<u128>().map_err(|error| {
                RpcError::InvalidArgument(format!("invalid fractional amount: {error}"))
            })
        })
        .transpose()?
        .unwrap_or(0);
    whole
        .checked_mul(ATOMIC_UNITS_PER_DNK)
        .and_then(|amount| amount.checked_add(fractional))
        .filter(|amount| *amount > 0)
        .ok_or_else(|| RpcError::InvalidArgument("amount is zero or overflows".into()))
}

fn parse_hash(value: &str) -> Result<Hash256, RpcError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RpcError::InvalidArgument(
            "target must contain exactly 64 hexadecimal characters".into(),
        ));
    }
    let mut hash = [0; 32];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|error| RpcError::InvalidArgument(format!("invalid target hex: {error}")))?;
    }
    Ok(hash)
}

fn take_data_directory(args: &[String]) -> Result<(Vec<String>, PathBuf), RpcError> {
    let mut command_args = Vec::with_capacity(args.len());
    let mut data_directory = None;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--data-dir" {
            if data_directory.is_some() || index + 1 >= args.len() {
                return Err(RpcError::InvalidArgument(
                    "--data-dir must be supplied once with a path".into(),
                ));
            }
            data_directory = Some(PathBuf::from(&args[index + 1]));
            index += 2;
        } else {
            command_args.push(args[index].clone());
            index += 1;
        }
    }
    Ok((
        command_args,
        data_directory.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIRECTORY)),
    ))
}

fn format_dnk(atomic_units: u128) -> String {
    format!(
        "{}.{:08}",
        atomic_units / ATOMIC_UNITS_PER_DNK,
        atomic_units % ATOMIC_UNITS_PER_DNK
    )
}

fn hex_hash(hash: &Hash256) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unix_timestamp() -> Result<u64, RpcError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| RpcError::InvalidArgument(format!("system clock error: {error}")))
}

fn usage() -> String {
    "usage: sul-node <status|balance|send|mine|snapshot|run> [options] [--data-dir PATH]".into()
}

fn command_usage(command: &str) -> String {
    match command {
        "status" => "usage: sul-node status [--data-dir PATH]".into(),
        "balance" => "usage: sul-node balance --account <ID> [--data-dir PATH]".into(),
        "send" => "usage: sul-node send --from <ID> --to <ID> --amount-dnk <DNK> --secret-key <HEX> [--occupancy-ppm <PPM>] [--data-dir PATH]".into(),
        "mine" => "usage: sul-node mine --miner <ID> [--occupancy-ppm <PPM>] [--target <HEX64>] [--timestamp <SECS>] [--max-nonce-attempts <N>] [--data-dir PATH]".into(),
        "snapshot" => "usage: sul-node snapshot [--data-dir PATH]".into(),
        "run" => "usage: sul-node run --peer-id <ID> [--listen <ADDR>] [--peers <ID@ADDR,...>] [--data-dir PATH]".into(),
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{test_account, test_signing_key, test_transfer};
    use crate::pow_randomx::{MockRandomXHasher, MAX_DIFFICULTY_TARGET};

    fn sample_tx(occupancy_ppm: u128) -> HybridTx {
        let transfer = test_transfer(1, 2, ATOMIC_UNITS_PER_DNK);
        let challenge = AntiSpamChallenge {
            prev_block_hash: [0; 32],
            tx_digest: transfer.digest(),
            amount_atomic: transfer.amount_atomic,
            occupancy_ppm,
        };
        HybridTx::Transparent {
            tx: transfer,
            nonce: solve_micro_pow(&challenge),
            challenge,
        }
    }

    #[test]
    fn status_balance_and_cli_commands_report_typed_state() {
        let mut engine = ChainEngine::new([0xA1; 32], 1_000, 125);
        let alice = test_account(1);
        let bob = test_account(2);
        engine
            .state
            .ledger
            .set_balance(alice.clone(), ATOMIC_UNITS_PER_DNK * 7);
        let mut rpc = NodeRpc::new(&mut engine, None);
        let hasher = MockRandomXHasher;

        let status = rpc.status();
        assert_eq!(status.height, None);
        assert_eq!(status.mempool_len, 0);
        assert_eq!(rpc.balance(&alice).dnk, "7.00000000");

        let output = run_cli_args(&["status".into()], &mut rpc, &hasher).unwrap();
        assert!(output.contains("height=none"));
        let output = run_cli_args(
            &["balance".into(), "--account".into(), alice.clone()],
            &mut rpc,
            &hasher,
        )
        .unwrap();
        assert!(output.contains("balance_atomic=700000000"));
        let output = run_cli_args(
            &[
                "send".into(),
                "--from".into(),
                alice.clone(),
                "--to".into(),
                bob,
                "--amount-dnk".into(),
                "0.1".into(),
                "--secret-key".into(),
                test_signing_key(1)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            ],
            &mut rpc,
            &hasher,
        )
        .unwrap();
        assert!(output.starts_with("transaction="));
        assert_eq!(rpc.status().mempool_len, 1);
    }

    #[test]
    fn submits_and_mines_a_pending_transaction() {
        let mut engine = ChainEngine::new([0xA2; 32], 1_000, 125);
        let alice = test_account(1);
        let bob = test_account(2);
        engine
            .state
            .ledger
            .set_balance(alice.clone(), 5 * ATOMIC_UNITS_PER_DNK);
        engine
            .state
            .ledger
            .set_balance(bob.clone(), 5 * ATOMIC_UNITS_PER_DNK);
        let mut rpc = NodeRpc::new(&mut engine, None);
        let hasher = MockRandomXHasher;

        rpc.submit_tx(sample_tx(DEFAULT_OCCUPANCY_PPM)).unwrap();
        assert_eq!(rpc.status().mempool_len, 1);
        let mined = rpc
            .mine_block(
                "miner_1",
                1_700_000_000,
                MAX_DIFFICULTY_TARGET,
                DEFAULT_OCCUPANCY_PPM,
                &hasher,
            )
            .unwrap();

        assert_eq!(mined.height, 0);
        assert_eq!(mined.transaction_count, 1);
        assert_eq!(rpc.status().mempool_len, 0);
        assert!(rpc.balance_atomic(&alice) < 5 * ATOMIC_UNITS_PER_DNK);
        assert!(rpc.balance_atomic(&bob) > 5 * ATOMIC_UNITS_PER_DNK);

        let output = run_cli_args(
            &[
                "mine".into(),
                "--miner".into(),
                "miner_2".into(),
                "--timestamp".into(),
                "1700000120".into(),
            ],
            &mut rpc,
            &hasher,
        )
        .unwrap();
        assert!(output.contains("height=1"));
    }

    #[test]
    fn failed_mining_restores_drained_mempool_transactions() {
        let mut engine = ChainEngine::new([0xA4; 32], 1_000, 125);
        let alice = test_account(1);
        let bob = test_account(2);
        engine
            .state
            .ledger
            .set_balance(alice, 5 * ATOMIC_UNITS_PER_DNK);
        engine
            .state
            .ledger
            .set_balance(bob, 5 * ATOMIC_UNITS_PER_DNK);
        let mut rpc = NodeRpc::new(&mut engine, None);
        let hasher = MockRandomXHasher;
        rpc.submit_tx(sample_tx(DEFAULT_OCCUPANCY_PPM)).unwrap();

        let result = rpc.mine_block_with_limit(
            &hasher,
            "miner_1",
            1_700_000_000,
            [0; 32],
            DEFAULT_OCCUPANCY_PPM,
            1,
        );
        assert!(matches!(result, Err(RpcError::MiningFailed(_))));
        assert_eq!(rpc.status().mempool_len, 1);
        assert_eq!(rpc.status().height, None);
    }

    #[test]
    fn submit_tx_rejects_an_invalid_transparent_signature() {
        let mut engine = ChainEngine::new([0xA5; 32], 1_000, 125);
        let mut rpc = NodeRpc::new(&mut engine, None);
        let HybridTx::Transparent {
            tx,
            challenge,
            nonce,
        } = sample_tx(DEFAULT_OCCUPANCY_PPM)
        else {
            unreachable!()
        };
        let mut invalid_tx = tx;
        invalid_tx.signature.response[0] ^= 1;

        assert!(matches!(
            rpc.submit_tx(HybridTx::Transparent {
                tx: invalid_tx,
                challenge,
                nonce,
            }),
            Err(RpcError::Chain(
                ChainEngineError::InvalidTransparentAuthorization
            ))
        ));
        assert_eq!(rpc.status().mempool_len, 0);
    }

    #[test]
    fn snapshot_roundtrip_preserves_chain_and_mempool() {
        let directory =
            std::env::temp_dir().join(format!("sul_rpc_snapshot_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let store = DiskStore::new(&directory).unwrap();
        let mut engine = ChainEngine::new([0xA3; 32], 1_000, 125);
        {
            let mut rpc = NodeRpc::new(&mut engine, Some(&store));
            rpc.submit_tx(sample_tx(DEFAULT_OCCUPANCY_PPM)).unwrap();
            rpc.save_snapshot().unwrap();
        }

        let mut restored_engine = ChainEngine::new([0; 32], 0, 0);
        let mut restored = NodeRpc::new(&mut restored_engine, Some(&store));
        restored.load_snapshot().unwrap();
        assert_eq!(restored.engine.genesis_seed, [0xA3; 32]);
        assert_eq!(restored.status().mempool_len, 1);
        drop(restored);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn parses_exact_dnk_amounts_and_rejects_excess_precision() {
        assert_eq!(parse_dnk_amount("12.345").unwrap(), 1_234_500_000);
        assert!(parse_dnk_amount("1.000000001").is_err());
    }
    #[test]
    fn cli_help_and_data_dir_persist_mined_block_across_invocations() {
        let directory =
            std::env::temp_dir().join(format!("sul_cli_data_dir_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let dir_str = directory.to_string_lossy().into_owned();

        let help_out = run_node_cli(&["mine".into(), "--help".into()]).unwrap();
        assert!(help_out.contains("usage: sul-node mine"));

        let mine_out = run_node_cli(&[
            "mine".into(),
            "--miner".into(),
            "miner_ops".into(),
            "--timestamp".into(),
            "1700000000".into(),
            "--target".into(),
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
            "--data-dir".into(),
            dir_str.clone(),
        ])
        .unwrap();
        assert!(mine_out.contains("height=0"));

        let status_out = run_node_cli(&["status".into(), "--data-dir".into(), dir_str]).unwrap();
        assert!(status_out.contains("height=0"));

        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn run_help_and_peer_list_validation() {
        let help = run_node_cli(&["run".into(), "--help".into()]).unwrap();
        assert!(help.contains("sul-node run"));

        let peers = parse_peer_specs("alpha@127.0.0.1:8333,beta@[::1]:8334").unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].0, "alpha");
        assert!(parse_peer_specs("alpha@127.0.0.1:8333,alpha@127.0.0.1:8334").is_err());
        assert!(parse_peer_specs("alpha@bad-address").is_err());
    }
}
