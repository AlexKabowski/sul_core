use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use crate::antispam::{challenge_matches_anchor_window, verify_micro_pow, AntiSpamError, Hash32};
use crate::chain_state::{HybridBlockReport, HybridChainError, HybridChainState, HybridTx};
use crate::ledger::TransferTx;
use crate::monetary::OCCUPANCY_SCALE;
use crate::params::{
    ANTI_SPAM_ANCHOR_WINDOW_BLOCKS, DIFFICULTY_RETARGET_WINDOW_BLOCKS, MEDIAN_TIME_PAST_BLOCKS,
};
use crate::pow_randomx::{
    retarget_difficulty_with_window, BlockHeader, ChainWork, ConsensusError, Hash256,
    RandomXHasher, MAX_DIFFICULTY_TARGET, MIN_DIFFICULTY_TARGET,
};
use crate::privacy::Key32;

pub const MAX_MEMPOOL_TXS: usize = 4_096;
pub const MAX_BLOCK_TXS: usize = 1_024;

pub fn hybrid_tx_challenge(tx: &HybridTx) -> &crate::antispam::AntiSpamChallenge {
    match tx {
        HybridTx::Transparent { challenge, .. } | HybridTx::Confidential { challenge, .. } => {
            challenge
        }
    }
}

pub fn hybrid_tx_nonce(tx: &HybridTx) -> u64 {
    match tx {
        HybridTx::Transparent { nonce, .. } | HybridTx::Confidential { nonce, .. } => *nonce,
    }
}

pub fn hybrid_tx_key_images(tx: &HybridTx) -> Vec<Key32> {
    match tx {
        HybridTx::Transparent { .. } => Vec::new(),
        HybridTx::Confidential { tx, .. } => {
            tx.inputs.iter().map(|input| input.key_image).collect()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub reward_recipient: String,
    pub txs: Vec<HybridTx>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlockInfo {
    pub hash: Hash256,
    pub parent_hash: Option<Hash256>,
    pub chainwork: ChainWork,
    pub occupancy_ppm: u128,
    pub block: Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEngineError {
    MerkleRootMismatch { expected: Hash256, actual: Hash256 },
    EmptyRewardRecipient,
    InvalidOccupancy { actual: u128, max: u128 },
    OccupancyMismatch { expected: u128, actual: u128 },
    InvalidTransparentAuthorization,
    RewardRecipientMismatch { supplied: String, committed: String },
    ChainWorkOverflow,
    TooManyTransactions { actual: usize, max: usize },
    MempoolFull { max: usize },
    DuplicateTx(Hash256),
    DuplicateBlockTx(Hash256),
    DuplicateTransparentAuthorization(Hash256),
    DuplicatePendingKeyImage(Key32),
    InvalidTransactionFields,
    InvalidAnchorWindow,
    InsufficientMicroPow(AntiSpamError),
    Consensus(ConsensusError),
    Chain(HybridChainError),
    UnknownParent(Hash256),
    ReorgFailed(String),
}

impl fmt::Display for ChainEngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MerkleRootMismatch { .. } => write!(f, "invalid merkle_root in block header"),
            Self::EmptyRewardRecipient => write!(f, "block reward recipient must not be empty"),
            Self::InvalidOccupancy { actual, max } => {
                write!(
                    f,
                    "block occupancy exceeds the allowed scale: {actual} > {max}"
                )
            }
            Self::OccupancyMismatch { expected, actual } => write!(
                f,
                "block occupancy does not match its contents: expected {expected}, got {actual}"
            ),
            Self::InvalidTransparentAuthorization => {
                write!(f, "transparent transaction authorization is invalid")
            }
            Self::RewardRecipientMismatch {
                supplied,
                committed,
            } => write!(
                f,
                "submitted reward recipient {supplied} differs from block commitment {committed}"
            ),
            Self::ChainWorkOverflow => write!(f, "accumulated chainwork exceeds 512 bits"),
            Self::TooManyTransactions { actual, max } => {
                write!(f, "block exceeds transaction limit: {actual} > {max}")
            }
            Self::MempoolFull { max } => write!(f, "mempool is full (limit {max})"),
            Self::DuplicateTx(_) => write!(f, "duplicate transaction in mempool"),
            Self::DuplicateBlockTx(id) => {
                write!(
                    f,
                    "duplicate transaction in block or its ancestry: {id:02x?}"
                )
            }
            Self::DuplicateTransparentAuthorization(_) => {
                write!(f, "duplicate transparent authorization in mempool")
            }
            Self::DuplicatePendingKeyImage(_) => {
                write!(f, "key image already pending in mempool")
            }
            Self::InvalidTransactionFields => {
                write!(f, "anti-spam challenge does not match the transaction")
            }
            Self::InvalidAnchorWindow => {
                write!(f, "stamp prev_block_hash outside anchor window")
            }
            Self::InsufficientMicroPow(e) => write!(f, "insufficient micro-PoW: {e:?}"),
            Self::Consensus(e) => write!(f, "consensus error: {e}"),
            Self::Chain(e) => write!(f, "chain state error: {e}"),
            Self::UnknownParent(_) => write!(f, "unknown parent block"),
            Self::ReorgFailed(msg) => write!(f, "reorganization failed: {msg}"),
        }
    }
}

impl std::error::Error for ChainEngineError {}

impl From<ConsensusError> for ChainEngineError {
    fn from(e: ConsensusError) -> Self {
        Self::Consensus(e)
    }
}

impl From<HybridChainError> for ChainEngineError {
    fn from(e: HybridChainError) -> Self {
        Self::Chain(e)
    }
}

/// Calculates the canonical BLAKE3 digest of a hybrid transaction.
pub fn hybrid_tx_digest(tx: &HybridTx) -> Hash256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SUL_HYBRID_TX_V2");
    match tx {
        HybridTx::Transparent {
            tx,
            challenge,
            nonce,
        } => {
            hasher.update(b"TRANSPARENT");
            hasher.update(&(tx.from.len() as u64).to_le_bytes());
            hasher.update(tx.from.as_bytes());
            hasher.update(&(tx.to.len() as u64).to_le_bytes());
            hasher.update(tx.to.as_bytes());
            hasher.update(&tx.amount_atomic.to_le_bytes());
            hasher.update(&tx.signature.nonce);
            hasher.update(&tx.signature.response);
            hasher.update(&challenge.prev_block_hash);
            hasher.update(&challenge.tx_digest);
            hasher.update(&challenge.amount_atomic.to_le_bytes());
            hasher.update(&challenge.occupancy_ppm.to_le_bytes());
            hasher.update(&nonce.to_le_bytes());
        }
        HybridTx::Confidential {
            tx,
            challenge,
            nonce,
        } => {
            hasher.update(b"CONFIDENTIAL");
            hasher.update(&tx.discount_atomic.to_le_bytes());
            hasher.update(&(tx.inputs.len() as u64).to_le_bytes());
            for inp in &tx.inputs {
                hasher.update(&(inp.ring_members.len() as u64).to_le_bytes());
                hasher.update(&(inp.ring_commitments.len() as u64).to_le_bytes());
                for member in &inp.ring_members {
                    hasher.update(member);
                }
                for commitment in &inp.ring_commitments {
                    hasher.update(&commitment.point);
                }
                hasher.update(&inp.key_image);
                hasher.update(&inp.pseudo_commitment.point);
            }
            hasher.update(&(tx.outputs.len() as u64).to_le_bytes());
            for out in &tx.outputs {
                hasher.update(&out.one_time_pub);
                hasher.update(&out.tx_ephemeral_pub);
                hasher.update(&[out.view_tag]);
                hasher.update(&out.commitment.point);
                hasher.update(&[out.range_proof.bit_length]);
                hasher.update(&out.range_proof.lo_commitment);
                hasher.update(&out.range_proof.hi_commitment);
                hasher.update(&(out.range_proof.lo_proof_bytes.len() as u64).to_le_bytes());
                hasher.update(&out.range_proof.lo_proof_bytes);
                hasher.update(&(out.range_proof.hi_proof_bytes.len() as u64).to_le_bytes());
                hasher.update(&out.range_proof.hi_proof_bytes);
            }
            hasher.update(&(tx.signature.inputs.len() as u64).to_le_bytes());
            for signature in &tx.signature.inputs {
                hasher.update(&signature.challenge_c0);
                hasher.update(&(signature.responses.len() as u64).to_le_bytes());
                for response in &signature.responses {
                    hasher.update(&response.spend);
                    hasher.update(&response.commitment);
                }
            }
            hasher.update(&challenge.prev_block_hash);
            hasher.update(&challenge.tx_digest);
            hasher.update(&challenge.amount_atomic.to_le_bytes());
            hasher.update(&challenge.occupancy_ppm.to_le_bytes());
            hasher.update(&nonce.to_le_bytes());
        }
    }
    *hasher.finalize().as_bytes()
}

pub fn compute_objective_occupancy_ppm(tx_count: usize) -> u128 {
    let max = MAX_BLOCK_TXS as u128;
    let count = tx_count.min(MAX_BLOCK_TXS) as u128;
    (count * OCCUPANCY_SCALE).div_ceil(max)
}

pub(crate) fn block_transaction_ids(
    txs: &[HybridTx],
    confirmed: &HashSet<Hash256>,
) -> Result<HashSet<Hash256>, ChainEngineError> {
    let mut seen_in_block = HashSet::with_capacity(txs.len());
    for tx in txs {
        let id = hybrid_tx_digest(tx);
        if !seen_in_block.insert(id) || confirmed.contains(&id) {
            return Err(ChainEngineError::DuplicateBlockTx(id));
        }
    }
    Ok(seen_in_block)
}

fn validate_objective_occupancy(
    block: &Block,
    occupancy_ppm: u128,
) -> Result<(), ChainEngineError> {
    let expected = compute_objective_occupancy_ppm(block.txs.len());
    if occupancy_ppm != expected {
        return Err(ChainEngineError::OccupancyMismatch {
            expected,
            actual: occupancy_ppm,
        });
    }
    Ok(())
}

/// Calculates the versioned binary Merkle root with domain-separated nodes.
pub fn compute_merkle_root(txs: &[HybridTx]) -> Hash256 {
    if txs.is_empty() {
        let mut h = blake3::Hasher::new();
        h.update(b"SUL_EMPTY_MERKLE_ROOT_V2");
        h.update(&0u64.to_le_bytes());
        return *h.finalize().as_bytes();
    }

    let leaf_count = txs.len() as u64;
    let mut level: Vec<Hash256> = txs
        .iter()
        .map(|tx| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"SUL_MERKLE_LEAF_V2");
            hasher.update(&leaf_count.to_le_bytes());
            hasher.update(&hybrid_tx_digest(tx));
            *hasher.finalize().as_bytes()
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let node = if i + 1 < level.len() {
                let right = level[i + 1];
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"SUL_MERKLE_NODE_V2");
                hasher.update(&leaf_count.to_le_bytes());
                hasher.update(&left);
                hasher.update(&right);
                *hasher.finalize().as_bytes()
            } else {
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"SUL_MERKLE_ODD_V2");
                hasher.update(&leaf_count.to_le_bytes());
                hasher.update(&left);
                *hasher.finalize().as_bytes()
            };
            next.push(node);
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Commits both the transaction tree and reward recipient into the block header.
pub fn compute_block_merkle_root(
    txs: &[HybridTx],
    reward_recipient: &str,
    occupancy_ppm: u128,
) -> Hash256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SUL_BLOCK_CONTENT_ROOT_V2");
    hasher.update(&(reward_recipient.len() as u64).to_le_bytes());
    hasher.update(reward_recipient.as_bytes());
    hasher.update(&occupancy_ppm.to_le_bytes());
    hasher.update(&compute_merkle_root(txs));
    *hasher.finalize().as_bytes()
}

impl Block {
    pub fn verify_merkle_root(&self, occupancy_ppm: u128) -> Result<(), ChainEngineError> {
        validate_objective_occupancy(self, occupancy_ppm)?;
        if self.reward_recipient.trim().is_empty() {
            return Err(ChainEngineError::EmptyRewardRecipient);
        }
        let actual = compute_block_merkle_root(&self.txs, &self.reward_recipient, occupancy_ppm);
        if actual != self.header.merkle_root {
            return Err(ChainEngineError::MerkleRootMismatch {
                expected: self.header.merkle_root,
                actual,
            });
        }
        Ok(())
    }
}

/// Mempool with anti-spam validation, anchor windows, and key-image uniqueness.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Mempool {
    pub max_txs: usize,
    entries: HashMap<Hash256, HybridTx>,
    order: VecDeque<Hash256>,
    pending_key_images: HashSet<Key32>,
}

impl Mempool {
    pub fn new(max_txs: usize) -> Self {
        Self {
            max_txs,
            entries: HashMap::new(),
            order: VecDeque::new(),
            pending_key_images: HashSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn pending_txs(&self) -> impl Iterator<Item = &HybridTx> {
        self.order.iter().filter_map(|id| self.entries.get(id))
    }

    pub(crate) fn pending_tx_ids(&self) -> impl Iterator<Item = Hash256> + '_ {
        self.order
            .iter()
            .filter(|id| self.entries.contains_key(*id))
            .copied()
    }

    pub fn insert_tx(
        &mut self,
        tx: HybridTx,
        chain_id: &[u8; 32],
        recent_block_hashes: &[Hash32],
    ) -> Result<Hash256, ChainEngineError> {
        if self.entries.len() >= self.max_txs {
            return Err(ChainEngineError::MempoolFull { max: self.max_txs });
        }

        let challenge = hybrid_tx_challenge(&tx).clone();
        let nonce = hybrid_tx_nonce(&tx);
        let key_images = hybrid_tx_key_images(&tx);

        let fields_match = match &tx {
            HybridTx::Transparent { tx, challenge, .. } => challenge.matches_transaction_fields(
                tx.digest(),
                tx.amount_atomic,
                challenge.occupancy_ppm,
            ),
            HybridTx::Confidential { tx, challenge, .. } => challenge.matches_transaction_fields(
                tx.digest(),
                tx.discount_atomic,
                challenge.occupancy_ppm,
            ),
        };
        if !fields_match {
            return Err(ChainEngineError::InvalidTransactionFields);
        }
        if let HybridTx::Transparent { tx, .. } = &tx {
            if !tx.verify_authorization(chain_id) {
                return Err(ChainEngineError::InvalidTransparentAuthorization);
            }
        }

        if !recent_block_hashes.is_empty()
            && !challenge_matches_anchor_window(&challenge, recent_block_hashes)
        {
            return Err(ChainEngineError::InvalidAnchorWindow);
        }

        verify_micro_pow(&challenge, nonce).map_err(ChainEngineError::InsufficientMicroPow)?;

        let id = hybrid_tx_digest(&tx);
        if self.entries.contains_key(&id) {
            return Err(ChainEngineError::DuplicateTx(id));
        }
        if let HybridTx::Transparent { tx: transfer, .. } = &tx {
            let authorization_id = transfer.authorization_id(chain_id);
            if self.entries.values().any(|pending| {
                matches!(
                    pending,
                    HybridTx::Transparent { tx, .. }
                        if tx.authorization_id(chain_id) == authorization_id
                )
            }) {
                return Err(ChainEngineError::DuplicateTransparentAuthorization(
                    authorization_id,
                ));
            }
        }

        for ki in &key_images {
            if self.pending_key_images.contains(ki) {
                return Err(ChainEngineError::DuplicatePendingKeyImage(*ki));
            }
        }

        for ki in key_images {
            self.pending_key_images.insert(ki);
        }
        self.order.push_back(id);
        self.entries.insert(id, tx);
        Ok(id)
    }

    pub fn drain_for_block(&mut self, max_txs: usize) -> Vec<HybridTx> {
        let take = max_txs.min(self.order.len());
        let mut selected = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(id) = self.order.pop_front() {
                if let Some(tx) = self.entries.remove(&id) {
                    if let HybridTx::Confidential { tx: ctx, .. } = &tx {
                        for inp in &ctx.inputs {
                            self.pending_key_images.remove(&inp.key_image);
                        }
                    }
                    selected.push(tx);
                }
            }
        }
        selected
    }

    pub fn prune_stale_anchors(&mut self, recent_block_hashes: &[Hash32]) {
        if recent_block_hashes.is_empty() {
            return;
        }
        let mut kept_order = VecDeque::with_capacity(self.order.len());
        while let Some(id) = self.order.pop_front() {
            let keep = self
                .entries
                .get(&id)
                .map(|tx| {
                    let ch = hybrid_tx_challenge(tx);
                    challenge_matches_anchor_window(ch, recent_block_hashes)
                })
                .unwrap_or(false);

            if keep {
                kept_order.push_back(id);
            } else if let Some(HybridTx::Confidential { tx: ctx, .. }) = self.entries.remove(&id) {
                for inp in ctx.inputs {
                    self.pending_key_images.remove(&inp.key_image);
                }
            }
        }
        self.order = kept_order;
    }

    pub fn contains_tx(&self, id: &Hash256) -> bool {
        self.entries.contains_key(id)
    }

    pub fn has_pending_key_image(&self, ki: &Key32) -> bool {
        self.pending_key_images.contains(ki)
    }

    pub fn reinsert_orphan_txs<F>(
        &mut self,
        orphan_txs: Vec<HybridTx>,
        chain_id: &[u8; 32],
        recent_block_hashes: &[Hash32],
        mut is_still_valid: F,
    ) -> usize
    where
        F: FnMut(&HybridTx) -> bool,
    {
        let mut reinserted = 0;
        let mut seen_in_batch = HashSet::new();

        for tx in orphan_txs {
            let id = hybrid_tx_digest(&tx);
            if !seen_in_batch.insert(id) || self.entries.contains_key(&id) {
                continue;
            }
            if !is_still_valid(&tx) {
                continue;
            }
            if self.insert_tx(tx, chain_id, recent_block_hashes).is_ok() {
                reinserted += 1;
            }
        }

        reinserted
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredNode {
    block: Block,
    hash: Hash256,
    parent_hash: Option<Hash256>,
    chainwork: ChainWork,
    occupancy_ppm: u128,
}

/// Chain engine with branch support and chainwork-based reorganization.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ChainEngine {
    pub genesis_seed: Hash256,
    pub initial_supply_sul: u128,
    pub initial_emission_bps: u128,
    pub state: HybridChainState,
    nodes: HashMap<Hash256, StoredNode>,
    canonical_hashes: Vec<Hash256>,
    pub mempool: Mempool,
}

impl ChainEngine {
    pub fn new(
        genesis_seed: Hash256,
        initial_supply_sul: u128,
        initial_emission_bps: u128,
    ) -> Self {
        Self {
            genesis_seed,
            initial_supply_sul,
            initial_emission_bps,
            state: HybridChainState::new(initial_supply_sul, initial_emission_bps),
            nodes: HashMap::new(),
            canonical_hashes: Vec::new(),
            mempool: Mempool::new(MAX_MEMPOOL_TXS),
        }
    }

    pub fn tip_hash(&self) -> Option<Hash256> {
        self.canonical_hashes.last().copied()
    }

    /// Returns accumulated work for the canonical tip, or zero for an empty chain.
    pub fn current_tip_work(&self) -> ChainWork {
        self.tip_hash()
            .and_then(|hash| self.nodes.get(&hash))
            .map(|node| node.chainwork)
            .unwrap_or(ChainWork::ZERO)
    }

    pub fn has_block(&self, hash: &Hash256) -> bool {
        self.nodes.contains_key(hash)
    }

    /// Copies stored block metadata needed by synchronization and disk persistence.
    pub fn stored_block_info(&self, hash: &Hash256) -> Option<StoredBlockInfo> {
        self.nodes.get(hash).map(|node| StoredBlockInfo {
            hash: node.hash,
            parent_hash: node.parent_hash,
            chainwork: node.chainwork,
            occupancy_ppm: node.occupancy_ppm,
            block: node.block.clone(),
        })
    }

    pub fn header_by_hash(&self, hash: &Hash256) -> Option<&BlockHeader> {
        self.nodes.get(hash).map(|node| &node.block.header)
    }

    pub fn ancestor_header(&self, hash: &Hash256, height: u64) -> Option<&BlockHeader> {
        let mut node = self.nodes.get(hash)?;
        while node.block.header.height > height {
            node = self.nodes.get(&node.parent_hash?)?;
        }
        (node.block.header.height == height).then_some(&node.block.header)
    }

    pub fn recent_ancestor_headers(&self, hash: &Hash256, limit: usize) -> Vec<BlockHeader> {
        let mut headers = Vec::with_capacity(limit);
        let mut cursor = self.nodes.get(hash).and_then(|node| node.parent_hash);
        while headers.len() < limit {
            let Some(parent_hash) = cursor else {
                break;
            };
            let Some(node) = self.nodes.get(&parent_hash) else {
                break;
            };
            headers.push(node.block.header.clone());
            cursor = node.parent_hash;
        }
        headers
    }

    pub fn discard_staged_blocks(&mut self, hashes: &[Hash256]) {
        let staged: HashSet<Hash256> = hashes.iter().copied().collect();
        for hash in hashes.iter().rev() {
            if self.canonical_hashes.contains(hash) {
                continue;
            }
            let has_external_child = self
                .nodes
                .values()
                .any(|node| node.parent_hash == Some(*hash) && !staged.contains(&node.hash));
            if !has_external_child {
                self.nodes.remove(hash);
            }
        }
    }

    /// Returns canonical blocks after the newest matching locator hash.
    pub fn canonical_blocks_after(
        &self,
        locator: &[Hash256],
        limit: usize,
    ) -> Vec<StoredBlockInfo> {
        let start = locator
            .iter()
            .find_map(|hash| {
                self.canonical_hashes
                    .iter()
                    .position(|canonical_hash| canonical_hash == hash)
                    .map(|index| index + 1)
            })
            .unwrap_or(0);

        self.canonical_hashes
            .iter()
            .skip(start)
            .take(limit)
            .filter_map(|hash| self.stored_block_info(hash))
            .collect()
    }

    pub fn canonical_hashes(&self) -> &[Hash256] {
        &self.canonical_hashes
    }

    pub fn tip_header(&self) -> Option<&BlockHeader> {
        self.tip_hash()
            .and_then(|h| self.nodes.get(&h))
            .map(|n| &n.block.header)
    }

    pub fn expected_next_difficulty_target(&self) -> Result<Hash256, ChainEngineError> {
        let Some(parent_hash) = self.tip_hash() else {
            return Ok(MAX_DIFFICULTY_TARGET);
        };
        let parent = self
            .header_by_hash(&parent_hash)
            .expect("canonical tip hash has a stored header");
        let height = parent
            .height
            .checked_add(1)
            .ok_or(ConsensusError::HeightOverflow)?;
        self.expected_difficulty_target(&parent_hash, height)
    }

    pub fn recent_block_hashes(&self) -> Vec<Hash32> {
        let win = ANTI_SPAM_ANCHOR_WINDOW_BLOCKS as usize;
        let start = self.canonical_hashes.len().saturating_sub(win);
        self.canonical_hashes[start..].to_vec()
    }

    pub fn is_transparent_authorization_consumed(&self, tx: &TransferTx) -> bool {
        self.state
            .consumed_transparent_authorizations
            .contains(&tx.authorization_id(&self.genesis_seed))
    }

    fn canonical_transaction_ids(&self) -> Result<HashSet<Hash256>, ChainEngineError> {
        let mut ids = HashSet::new();
        for hash in &self.canonical_hashes {
            let node = self
                .nodes
                .get(hash)
                .ok_or_else(|| ChainEngineError::ReorgFailed("missing canonical node".into()))?;
            ids.extend(node.block.txs.iter().map(hybrid_tx_digest));
        }
        Ok(ids)
    }

    /// Validates and stores a block without changing the canonical chain state.
    pub fn stage_block<H: RandomXHasher>(
        &mut self,
        block: Block,
        hasher: &H,
        occupancy_ppm: u128,
    ) -> Result<Hash256, ChainEngineError> {
        if occupancy_ppm > OCCUPANCY_SCALE {
            return Err(ChainEngineError::InvalidOccupancy {
                actual: occupancy_ppm,
                max: OCCUPANCY_SCALE,
            });
        }
        if block.txs.len() > MAX_BLOCK_TXS {
            return Err(ChainEngineError::TooManyTransactions {
                actual: block.txs.len(),
                max: MAX_BLOCK_TXS,
            });
        }
        validate_objective_occupancy(&block, occupancy_ppm)?;
        block.verify_merkle_root(occupancy_ppm)?;
        let parent_node = if block.header.height == 0 {
            None
        } else {
            let parent = self.nodes.get(&block.header.prev_block_hash).ok_or(
                ChainEngineError::UnknownParent(block.header.prev_block_hash),
            )?;
            block.header.validate_parent(&parent.block.header)?;
            Some(parent)
        };
        self.validate_header_consensus(&block.header)?;
        block.header.verify_pow(hasher, &self.genesis_seed)?;
        let hash = block.header.structural_digest();
        if self.nodes.contains_key(&hash) {
            return Ok(hash);
        }

        let chainwork = parent_node
            .map_or(ChainWork::ZERO, |parent| parent.chainwork)
            .checked_add(ChainWork::from_difficulty_target(
                &block.header.difficulty_target,
            ))
            .ok_or(ChainEngineError::ChainWorkOverflow)?;
        self.nodes.insert(
            hash,
            StoredNode {
                block,
                hash,
                parent_hash: parent_node.map(|parent| parent.hash),
                chainwork,
                occupancy_ppm,
            },
        );
        Ok(hash)
    }

    /// Activates a fully staged branch only when its accumulated work beats the current tip.
    pub fn activate_chain<H: RandomXHasher>(
        &mut self,
        target_tip_hash: Hash256,
        hasher: &H,
    ) -> Result<HybridBlockReport, ChainEngineError> {
        let target_work = self
            .nodes
            .get(&target_tip_hash)
            .ok_or(ChainEngineError::UnknownParent(target_tip_hash))?
            .chainwork;
        if target_work <= self.current_tip_work() {
            return Err(ChainEngineError::ReorgFailed(
                "staged branch does not exceed canonical chainwork".to_string(),
            ));
        }
        self.reorganize_to(target_tip_hash, hasher)
    }

    pub fn submit_block<H: RandomXHasher>(
        &mut self,
        block: Block,
        hasher: &H,
        miner_id: impl Into<String>,
        occupancy_ppm: u128,
    ) -> Result<HybridBlockReport, ChainEngineError> {
        if occupancy_ppm > OCCUPANCY_SCALE {
            return Err(ChainEngineError::InvalidOccupancy {
                actual: occupancy_ppm,
                max: OCCUPANCY_SCALE,
            });
        }
        if block.txs.len() > MAX_BLOCK_TXS {
            return Err(ChainEngineError::TooManyTransactions {
                actual: block.txs.len(),
                max: MAX_BLOCK_TXS,
            });
        }

        validate_objective_occupancy(&block, occupancy_ppm)?;
        block.verify_merkle_root(occupancy_ppm)?;
        let supplied_recipient = miner_id.into();
        if supplied_recipient != block.reward_recipient {
            return Err(ChainEngineError::RewardRecipientMismatch {
                supplied: supplied_recipient,
                committed: block.reward_recipient,
            });
        }

        let parent_node = if block.header.height == 0 {
            None
        } else {
            let p = self.nodes.get(&block.header.prev_block_hash).ok_or(
                ChainEngineError::UnknownParent(block.header.prev_block_hash),
            )?;
            Some(p.clone())
        };

        self.validate_header_consensus(&block.header)?;
        block.header.verify_pow(hasher, &self.genesis_seed)?;
        let block_hash = block.header.structural_digest();
        if self.nodes.contains_key(&block_hash) {
            return Err(ChainEngineError::Consensus(
                ConsensusError::InvalidPrevHash {
                    expected: block.header.prev_block_hash,
                    actual: block_hash,
                },
            ));
        }

        let parent_work = parent_node
            .as_ref()
            .map(|node| node.chainwork)
            .unwrap_or(ChainWork::ZERO);
        let new_work = parent_work
            .checked_add(ChainWork::from_difficulty_target(
                &block.header.difficulty_target,
            ))
            .ok_or(ChainEngineError::ChainWorkOverflow)?;

        let is_extending_tip = match (self.tip_hash(), &parent_node) {
            (Some(tip), Some(p)) => p.hash == tip,
            (None, None) => true,
            _ => false,
        };

        if is_extending_tip {
            if !block.txs.is_empty() {
                block_transaction_ids(&block.txs, &self.canonical_transaction_ids()?)?;
            }
            let parent_header = parent_node.as_ref().map(|n| &n.block.header);
            let recent_hashes = self.recent_block_hashes();
            let report = self.state.apply_hybrid_block(
                parent_header,
                &block.header,
                hasher,
                &self.genesis_seed,
                &block.txs,
                &recent_hashes,
                block.reward_recipient.clone(),
                occupancy_ppm,
            )?;

            self.nodes.insert(
                block_hash,
                StoredNode {
                    block,
                    hash: block_hash,
                    parent_hash: parent_node.map(|n| n.hash),
                    chainwork: new_work,
                    occupancy_ppm,
                },
            );
            self.canonical_hashes.push(block_hash);

            let recent = self.recent_block_hashes();
            self.mempool.prune_stale_anchors(&recent);
            return Ok(report);
        }

        // Store the alternative branch and check whether it exceeds the canonical chainwork.
        let current_tip_work = self
            .tip_hash()
            .and_then(|h| self.nodes.get(&h))
            .map(|n| n.chainwork)
            .unwrap_or(ChainWork::ZERO);

        let parent_hash_opt = parent_node.map(|n| n.hash);
        self.nodes.insert(
            block_hash,
            StoredNode {
                block,
                hash: block_hash,
                parent_hash: parent_hash_opt,
                chainwork: new_work,
                occupancy_ppm,
            },
        );

        if new_work > current_tip_work {
            self.reorganize_to(block_hash, hasher)
        } else {
            Err(ChainEngineError::ReorgFailed(
                "alternative branch does not exceed canonical chainwork".to_string(),
            ))
        }
    }

    fn reorganize_to<H: RandomXHasher>(
        &mut self,
        target_tip_hash: Hash256,
        hasher: &H,
    ) -> Result<HybridBlockReport, ChainEngineError> {
        let mut branch_hashes = Vec::new();
        let mut cursor = Some(target_tip_hash);
        while let Some(h) = cursor {
            let node = self
                .nodes
                .get(&h)
                .ok_or_else(|| ChainEngineError::ReorgFailed("broken fork path".into()))?;
            node.block.header.validate_version()?;
            branch_hashes.push(h);
            cursor = node.parent_hash;
        }
        branch_hashes.reverse();

        let state_backup = self.state.clone();
        let canon_backup = self.canonical_hashes.clone();

        self.state = HybridChainState::new(self.initial_supply_sul, self.initial_emission_bps);

        let mut last_report: Option<HybridBlockReport> = None;
        let mut prev_header_opt: Option<BlockHeader> = None;
        let mut recent_hashes = Vec::new();
        let mut confirmed_tx_ids = HashSet::new();
        for h in &branch_hashes {
            let node = self
                .nodes
                .get(h)
                .ok_or_else(|| ChainEngineError::ReorgFailed("missing fork node".into()))?
                .clone();
            if let Err(err) = node.block.verify_merkle_root(node.occupancy_ppm) {
                self.state = state_backup;
                self.canonical_hashes = canon_backup;
                return Err(err);
            }
            let block_ids = match block_transaction_ids(&node.block.txs, &confirmed_tx_ids) {
                Ok(ids) => ids,
                Err(err) => {
                    self.state = state_backup;
                    self.canonical_hashes = canon_backup;
                    return Err(err);
                }
            };

            match self.state.apply_hybrid_block(
                prev_header_opt.as_ref(),
                &node.block.header,
                hasher,
                &self.genesis_seed,
                &node.block.txs,
                &recent_hashes,
                node.block.reward_recipient.clone(),
                node.occupancy_ppm,
            ) {
                Ok(rep) => {
                    confirmed_tx_ids.extend(block_ids);
                    prev_header_opt = Some(node.block.header.clone());
                    last_report = Some(rep);
                    recent_hashes.push(*h);
                    let anchor_window = ANTI_SPAM_ANCHOR_WINDOW_BLOCKS as usize;
                    if recent_hashes.len() > anchor_window {
                        recent_hashes.remove(0);
                    }
                }
                Err(err) => {
                    self.state = state_backup;
                    self.canonical_hashes = canon_backup;
                    return Err(ChainEngineError::Chain(err));
                }
            }
        }

        self.canonical_hashes = branch_hashes;
        let recent = self.recent_block_hashes();
        self.mempool.prune_stale_anchors(&recent);

        let new_canon_set: HashSet<Hash256> = self.canonical_hashes.iter().copied().collect();
        let mut orphan_txs = Vec::new();
        for old_hash in &canon_backup {
            if new_canon_set.contains(old_hash) {
                continue;
            }
            if let Some(node) = self.nodes.get(old_hash) {
                for tx in &node.block.txs {
                    let tx_id = hybrid_tx_digest(tx);
                    if !confirmed_tx_ids.contains(&tx_id) {
                        orphan_txs.push(tx.clone());
                    }
                }
            }
        }

        let state_ref = &self.state;
        let genesis_seed = self.genesis_seed;
        self.mempool
            .reinsert_orphan_txs(orphan_txs, &self.genesis_seed, &recent, |tx| match tx {
                HybridTx::Transparent { tx, challenge, .. } => {
                    if state_ref
                        .consumed_transparent_authorizations
                        .contains(&tx.authorization_id(&genesis_seed))
                    {
                        return false;
                    }
                    let Some(bal) = state_ref.ledger.balances.get(&tx.from) else {
                        return false;
                    };
                    let discount = crate::monetary::MonetaryState::calculate_tx_discount(
                        tx.amount_atomic,
                        challenge.occupancy_ppm,
                    );
                    match tx.amount_atomic.checked_add(discount) {
                        Some(total) => *bal >= total,
                        None => false,
                    }
                }
                HybridTx::Confidential { tx, .. } => tx
                    .inputs
                    .iter()
                    .all(|inp| !state_ref.spent_key_images.contains(&inp.key_image)),
            });

        last_report.ok_or_else(|| ChainEngineError::ReorgFailed("empty branch".into()))
    }

    pub(crate) fn validate_header_consensus(
        &self,
        header: &BlockHeader,
    ) -> Result<(), ChainEngineError> {
        header.validate_version()?;

        if header.height == 0 {
            let hash = header.structural_digest();
            let conflicting_genesis = self
                .nodes
                .values()
                .any(|node| node.block.header.height == 0 && node.hash != hash);
            if header.prev_block_hash != [0; 32] || conflicting_genesis {
                return Err(ConsensusError::InvalidGenesisHeader.into());
            }
            if header.difficulty_target < MIN_DIFFICULTY_TARGET {
                return Err(ConsensusError::InvalidDifficultyTargetRange {
                    actual: header.difficulty_target,
                }
                .into());
            }
            return Ok(());
        }

        let parent = self
            .nodes
            .get(&header.prev_block_hash)
            .ok_or(ChainEngineError::UnknownParent(header.prev_block_hash))?;
        let parent_header = &parent.block.header;
        let recent_headers =
            self.recent_ancestor_headers(&parent.hash, MEDIAN_TIME_PAST_BLOCKS.saturating_sub(1));
        let expected_target = self.expected_difficulty_target(&parent.hash, header.height)?;
        if header.difficulty_target < MIN_DIFFICULTY_TARGET {
            return Err(ConsensusError::InvalidDifficultyTargetRange {
                actual: header.difficulty_target,
            }
            .into());
        }
        header.validate_parent_with_history(
            parent_header,
            &recent_headers,
            Some(&expected_target),
        )?;
        Ok(())
    }

    fn expected_difficulty_target(
        &self,
        parent_hash: &Hash256,
        child_height: u64,
    ) -> Result<Hash256, ChainEngineError> {
        let parent = self
            .nodes
            .get(parent_hash)
            .ok_or(ChainEngineError::UnknownParent(*parent_hash))?;
        if !child_height.is_multiple_of(DIFFICULTY_RETARGET_WINDOW_BLOCKS) {
            return Ok(parent.block.header.difficulty_target);
        }

        let start_height = child_height.saturating_sub(DIFFICULTY_RETARGET_WINDOW_BLOCKS);
        let start_header = self.ancestor_header(parent_hash, start_height).ok_or(
            ConsensusError::MissingDifficultyHistory {
                height: start_height,
            },
        )?;
        Ok(retarget_difficulty_with_window(
            &parent.block.header.difficulty_target,
            DIFFICULTY_RETARGET_WINDOW_BLOCKS,
            start_header.timestamp,
            parent.block.header.timestamp,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::antispam::{solve_micro_pow, AntiSpamChallenge};
    use crate::ledger::{test_account, test_transfer, LedgerError};
    use crate::monetary::{MonetaryState, OCCUPANCY_SCALE};
    use crate::params::ATOMIC_UNITS_PER_SUL;
    use crate::pow_randomx::MockRandomXHasher;

    #[test]
    fn block_merkle_root_commits_to_reward_recipient() {
        let header = BlockHeader {
            version: 1,
            height: 0,
            prev_block_hash: [0; 32],
            merkle_root: compute_block_merkle_root(&[], "alice", 0),
            timestamp: 1_700_000_000,
            difficulty_target: [0xFF; 32],
            nonce: 0,
        };
        let block = Block {
            header,
            reward_recipient: "bob".into(),
            txs: Vec::new(),
        };
        assert!(matches!(
            block.verify_merkle_root(0),
            Err(ChainEngineError::MerkleRootMismatch { .. })
        ));
    }

    #[test]
    fn merkle_root_distinguishes_unambiguous_odd_leaf_counts() {
        let tx_a = make_tx(&[0; 32], 1, 2, 1, [0x11; 32], OCCUPANCY_SCALE);
        let tx_b = make_tx(&[0; 32], 2, 3, 2, [0x11; 32], OCCUPANCY_SCALE);
        let tx_c = make_tx(&[0; 32], 3, 4, 3, [0x11; 32], OCCUPANCY_SCALE);
        let three = vec![tx_a, tx_b, tx_c.clone()];
        let four = vec![three[0].clone(), three[1].clone(), tx_c.clone(), tx_c];

        assert_ne!(compute_merkle_root(&three), compute_merkle_root(&four));
    }

    #[test]
    fn block_occupancy_is_derived_from_transaction_count() {
        assert_eq!(compute_objective_occupancy_ppm(0), 0);
        assert_eq!(compute_objective_occupancy_ppm(1), 977);
        assert_eq!(
            compute_objective_occupancy_ppm(MAX_BLOCK_TXS),
            OCCUPANCY_SCALE
        );
        assert_eq!(
            compute_objective_occupancy_ppm(MAX_BLOCK_TXS + 1),
            OCCUPANCY_SCALE
        );

        let mut engine = ChainEngine::new([0xB1; 32], 1_000, 125);
        let block = Block {
            header: BlockHeader {
                version: 1,
                height: 0,
                prev_block_hash: [0; 32],
                merkle_root: compute_block_merkle_root(&[], "miner", 1),
                timestamp: 1_700_000_000,
                difficulty_target: [0xFF; 32],
                nonce: 0,
            },
            reward_recipient: "miner".into(),
            txs: Vec::new(),
        };

        assert!(matches!(
            engine.submit_block(block, &MockRandomXHasher, "miner", 1),
            Err(ChainEngineError::OccupancyMismatch {
                expected: 0,
                actual: 1
            })
        ));
    }

    fn mine_valid_header(
        hasher: &MockRandomXHasher,
        genesis_seed: &Hash256,
        height: u64,
        prev_block_hash: Hash256,
        merkle_root: Hash256,
        timestamp: u64,
        target: Hash256,
    ) -> (BlockHeader, Hash256) {
        let mut header = BlockHeader {
            version: 1,
            height,
            prev_block_hash,
            merkle_root,
            timestamp,
            difficulty_target: target,
            nonce: 0,
        };
        loop {
            if header.verify_pow(hasher, genesis_seed).is_ok() {
                let block_hash = header.structural_digest();
                return (header, block_hash);
            }
            header.nonce = header.nonce.wrapping_add(1);
        }
    }

    fn make_tx(
        chain_id: &[u8; 32],
        from: u64,
        to: u64,
        amount_sul: u128,
        prev_block_hash: Hash32,
        occ: u128,
    ) -> HybridTx {
        let amount = amount_sul * ATOMIC_UNITS_PER_SUL;
        let tx = test_transfer(chain_id, from, to, amount);
        let ch = AntiSpamChallenge {
            prev_block_hash,
            tx_digest: tx.digest(),
            amount_atomic: amount,
            occupancy_ppm: occ,
        };
        let nonce = solve_micro_pow(&ch);
        HybridTx::Transparent {
            tx,
            challenge: ch,
            nonce,
        }
    }

    fn block_with_txs(
        seed: &Hash256,
        height: u64,
        parent: Hash256,
        timestamp: u64,
        miner: &str,
        txs: Vec<HybridTx>,
    ) -> Block {
        let occupancy = compute_objective_occupancy_ppm(txs.len());
        let (header, _) = mine_valid_header(
            &MockRandomXHasher,
            seed,
            height,
            parent,
            compute_block_merkle_root(&txs, miner, occupancy),
            timestamp,
            [0xFF; 32],
        );
        Block {
            header,
            reward_recipient: miner.into(),
            txs,
        }
    }

    fn submit_test_block(engine: &mut ChainEngine, block: Block) -> Hash256 {
        let hash = block.header.structural_digest();
        let occupancy = compute_objective_occupancy_ppm(block.txs.len());
        let miner = block.reward_recipient.clone();
        engine
            .submit_block(block, &MockRandomXHasher, miner, occupancy)
            .unwrap();
        hash
    }

    #[test]
    fn rejects_identical_transactions_within_block() {
        let seed = [0xC1; 32];
        let mut engine = ChainEngine::new(seed, 100_000_000_000, 125);
        let sender = test_account(1);
        let receiver = test_account(2);
        let genesis = block_with_txs(&seed, 0, [0; 32], 1_700_000_000, &sender, vec![]);
        let genesis_hash = submit_test_block(&mut engine, genesis);
        let tx = make_tx(&seed, 1, 2, 1, genesis_hash, OCCUPANCY_SCALE);
        let id = hybrid_tx_digest(&tx);
        let block = block_with_txs(
            &seed,
            1,
            genesis_hash,
            1_700_000_120,
            &receiver,
            vec![tx.clone(), tx],
        );
        let before = engine.state.clone();

        assert_eq!(
            engine
                .submit_block(
                    block,
                    &MockRandomXHasher,
                    receiver,
                    compute_objective_occupancy_ppm(2)
                )
                .unwrap_err(),
            ChainEngineError::DuplicateBlockTx(id)
        );
        assert_eq!(engine.tip_hash(), Some(genesis_hash));
        assert_eq!(engine.state.ledger.balances, before.ledger.balances);
        assert_eq!(engine.state.monetary, before.monetary);
    }

    #[test]
    fn rejects_previously_confirmed_transaction_after_deserialization() {
        let seed = [0xC2; 32];
        let mut engine = ChainEngine::new(seed, 100_000_000_000, 125);
        let sender = test_account(1);
        let receiver = test_account(2);
        let genesis = block_with_txs(&seed, 0, [0; 32], 1_700_000_000, &sender, vec![]);
        let genesis_hash = submit_test_block(&mut engine, genesis);
        let tx = make_tx(&seed, 1, 2, 1, genesis_hash, OCCUPANCY_SCALE);
        let id = hybrid_tx_digest(&tx);
        let first = block_with_txs(
            &seed,
            1,
            genesis_hash,
            1_700_000_120,
            &receiver,
            vec![tx.clone()],
        );
        let first_hash = submit_test_block(&mut engine, first);
        let mut restored: ChainEngine =
            bincode::deserialize(&bincode::serialize(&engine).unwrap()).unwrap();
        let before = restored.state.clone();
        let repeated = block_with_txs(&seed, 2, first_hash, 1_700_000_240, &receiver, vec![tx]);

        assert_eq!(
            restored
                .submit_block(
                    repeated,
                    &MockRandomXHasher,
                    receiver,
                    compute_objective_occupancy_ppm(1)
                )
                .unwrap_err(),
            ChainEngineError::DuplicateBlockTx(id)
        );
        assert_eq!(restored.tip_hash(), Some(first_hash));
        assert_eq!(restored.state.ledger.balances, before.ledger.balances);
        assert_eq!(restored.state.monetary, before.monetary);
    }

    #[test]
    fn reorg_rejects_duplicate_ancestor_or_branch_transactions_atomically() {
        let seed = [0xC3; 32];
        let mut engine = ChainEngine::new(seed, 100_000_000_000, 125);
        let sender = test_account(1);
        let receiver = test_account(2);
        let genesis = block_with_txs(&seed, 0, [0; 32], 1_700_000_000, &sender, vec![]);
        let genesis_hash = submit_test_block(&mut engine, genesis);
        let confirmed_tx = make_tx(&seed, 1, 2, 1, genesis_hash, OCCUPANCY_SCALE);
        let first = block_with_txs(
            &seed,
            1,
            genesis_hash,
            1_700_000_120,
            &receiver,
            vec![confirmed_tx.clone()],
        );
        let fork_point = submit_test_block(&mut engine, first);
        let canonical = block_with_txs(&seed, 2, fork_point, 1_700_000_240, "miner", vec![]);
        let canonical_tip = submit_test_block(&mut engine, canonical);

        let new_tx = make_tx(&seed, 1, 2, 1, fork_point, OCCUPANCY_SCALE);
        for (txs, tip_txs) in [
            (vec![confirmed_tx.clone()], vec![]),
            (vec![new_tx.clone(), new_tx.clone()], vec![]),
            (vec![new_tx.clone()], vec![new_tx.clone()]),
        ] {
            let mut candidate = engine.clone();
            let expected_id = hybrid_tx_digest(&txs[0]);
            let fork = block_with_txs(&seed, 2, fork_point, 1_700_000_241, "miner", txs);
            let fork_occ = compute_objective_occupancy_ppm(fork.txs.len());
            let fork_hash = candidate
                .stage_block(fork, &MockRandomXHasher, fork_occ)
                .unwrap();
            let tip = block_with_txs(&seed, 3, fork_hash, 1_700_000_361, "miner", tip_txs);
            let tip_occ = compute_objective_occupancy_ppm(tip.txs.len());
            let tip_hash = candidate
                .stage_block(tip, &MockRandomXHasher, tip_occ)
                .unwrap();
            let before = candidate.state.clone();
            let hashes_before = candidate.canonical_hashes().to_vec();
            let mempool_before = candidate.mempool.pending_tx_ids().collect::<Vec<_>>();

            assert_eq!(
                candidate
                    .activate_chain(tip_hash, &MockRandomXHasher)
                    .unwrap_err(),
                ChainEngineError::DuplicateBlockTx(expected_id)
            );
            assert_eq!(candidate.tip_hash(), Some(canonical_tip));
            assert_eq!(candidate.canonical_hashes(), hashes_before);
            assert_eq!(candidate.state.ledger.balances, before.ledger.balances);
            assert_eq!(candidate.state.monetary, before.monetary);
            assert_eq!(
                candidate.state.consumed_transparent_authorizations,
                before.consumed_transparent_authorizations
            );
            assert_eq!(
                candidate.mempool.pending_tx_ids().collect::<Vec<_>>(),
                mempool_before
            );
        }
    }

    #[test]
    fn reorg_may_include_transaction_only_in_displaced_branch() {
        let seed = [0xC4; 32];
        let mut engine = ChainEngine::new(seed, 100_000_000_000, 125);
        let sender = test_account(1);
        let receiver = test_account(2);
        let genesis = block_with_txs(&seed, 0, [0; 32], 1_700_000_000, &sender, vec![]);
        let genesis_hash = submit_test_block(&mut engine, genesis);
        let first = block_with_txs(&seed, 1, genesis_hash, 1_700_000_120, &receiver, vec![]);
        let first_hash = submit_test_block(&mut engine, first);
        let tx = make_tx(&seed, 1, 2, 1, genesis_hash, OCCUPANCY_SCALE);
        let canonical = block_with_txs(
            &seed,
            2,
            first_hash,
            1_700_000_240,
            &receiver,
            vec![tx.clone()],
        );
        submit_test_block(&mut engine, canonical);
        let fork = block_with_txs(&seed, 1, genesis_hash, 1_700_000_121, &receiver, vec![tx]);
        let fork_hash = engine
            .stage_block(fork, &MockRandomXHasher, compute_objective_occupancy_ppm(1))
            .unwrap();
        let fork_second = block_with_txs(&seed, 2, fork_hash, 1_700_000_241, "miner", vec![]);
        let fork_second_hash = engine
            .stage_block(fork_second, &MockRandomXHasher, 0)
            .unwrap();
        let fork_tip = block_with_txs(&seed, 3, fork_second_hash, 1_700_000_361, "miner", vec![]);
        let fork_tip_hash = engine.stage_block(fork_tip, &MockRandomXHasher, 0).unwrap();

        engine
            .activate_chain(fork_tip_hash, &MockRandomXHasher)
            .unwrap();
        assert_eq!(engine.tip_hash(), Some(fork_tip_hash));
        assert!(engine.mempool.is_empty());
    }

    #[test]
    fn snapshot_load_rejects_duplicate_transactions() {
        let seed = [0xC5; 32];
        let mut engine = ChainEngine::new(seed, 100_000_000_000, 125);
        let sender = test_account(1);
        let receiver = test_account(2);
        let genesis = block_with_txs(&seed, 0, [0; 32], 1_700_000_000, &sender, vec![]);
        let genesis_hash = submit_test_block(&mut engine, genesis);
        let tx = make_tx(&seed, 1, 2, 1, genesis_hash, OCCUPANCY_SCALE);
        let first = block_with_txs(
            &seed,
            1,
            genesis_hash,
            1_700_000_120,
            &receiver,
            vec![tx.clone()],
        );
        let first_hash = submit_test_block(&mut engine, first);
        let duplicate = block_with_txs(&seed, 2, first_hash, 1_700_000_240, &receiver, vec![tx]);
        let directory = std::env::temp_dir().join(format!(
            "sul_duplicate_snapshot_{}_{}",
            std::process::id(),
            u64::from_le_bytes(seed[..8].try_into().unwrap())
        ));
        std::fs::create_dir(&directory).unwrap();
        let store = crate::persistence::DiskStore::new(&directory).unwrap();
        store.save_engine_snapshot(&engine).unwrap();
        let mut restored = store.load_engine_snapshot().unwrap();
        assert!(matches!(
            restored.submit_block(
                duplicate.clone(),
                &MockRandomXHasher,
                &receiver,
                compute_objective_occupancy_ppm(1)
            ),
            Err(ChainEngineError::DuplicateBlockTx(_))
        ));

        let duplicate_hash = engine
            .stage_block(
                duplicate,
                &MockRandomXHasher,
                compute_objective_occupancy_ppm(1),
            )
            .unwrap();
        engine.canonical_hashes.push(duplicate_hash);
        store.save_engine_snapshot(&engine).unwrap();
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(crate::persistence::PersistenceError::SemanticValidation(reason))
                if reason.contains("duplicate transaction")
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn stage_and_submit_enforce_parent_mtp_and_retarget_rules() {
        let seed = [0x19; 32];
        let hasher = MockRandomXHasher;
        let occupancy = 0;
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        let (genesis, genesis_hash) = mine_valid_header(
            &hasher,
            &seed,
            0,
            [0; 32],
            compute_block_merkle_root(&[], "miner_genesis", occupancy),
            1_700_000_000,
            [0xFF; 32],
        );
        engine
            .submit_block(
                Block {
                    header: genesis,
                    reward_recipient: "miner_genesis".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_genesis",
                occupancy,
            )
            .unwrap();

        let wrong_target_block = Block {
            header: BlockHeader {
                version: 1,
                height: 1,
                prev_block_hash: genesis_hash,
                merkle_root: compute_block_merkle_root(&[], "miner_wrong_target", occupancy),
                timestamp: 1_700_000_120,
                difficulty_target: [0x7F; 32],
                nonce: 0,
            },
            reward_recipient: "miner_wrong_target".into(),
            txs: Vec::new(),
        };
        assert!(matches!(
            engine.submit_block(wrong_target_block, &hasher, "miner_wrong_target", occupancy,),
            Err(ChainEngineError::Consensus(
                ConsensusError::InvalidDifficultyTarget { .. }
            ))
        ));

        let median_time_block = Block {
            header: BlockHeader {
                version: 1,
                height: 1,
                prev_block_hash: genesis_hash,
                merkle_root: compute_block_merkle_root(&[], "miner_mtp", occupancy),
                timestamp: 1_700_000_000,
                difficulty_target: [0xFF; 32],
                nonce: 0,
            },
            reward_recipient: "miner_mtp".into(),
            txs: Vec::new(),
        };
        assert!(matches!(
            engine.stage_block(median_time_block, &hasher, occupancy),
            Err(ChainEngineError::Consensus(
                ConsensusError::InvalidMedianTimePast { .. }
            ))
        ));
    }

    #[test]
    fn submit_and_stage_reject_occupancy_above_scale() {
        let seed = [0xC2; 32];
        let hasher = MockRandomXHasher;
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        let occupancy = OCCUPANCY_SCALE + 1;
        let (block, _) = empty_block_for(
            &hasher,
            &seed,
            0,
            [0; 32],
            1_700_000_000,
            "miner",
            occupancy,
        );

        assert!(matches!(
            engine.submit_block(block.clone(), &hasher, "miner", occupancy),
            Err(ChainEngineError::InvalidOccupancy { .. })
        ));
        assert!(matches!(
            engine.stage_block(block, &hasher, occupancy),
            Err(ChainEngineError::InvalidOccupancy { .. })
        ));
        assert_eq!(engine.tip_hash(), None);
    }

    #[test]
    fn reorg_switches_to_higher_chainwork_branch_and_updates_ledger() {
        let genesis = [0x11u8; 32];
        let hasher = MockRandomXHasher;
        let target = [0xFFu8; 32];

        let mut engine = ChainEngine::new(genesis, 1_000, 125);
        let occ = 0;

        let (genesis_header, genesis_hash) = mine_valid_header(
            &hasher,
            &genesis,
            0,
            [0u8; 32],
            compute_block_merkle_root(&[], "miner_genesis", occ),
            1_700_000_000,
            [0xFF; 32],
        );
        engine
            .submit_block(
                Block {
                    header: genesis_header,
                    reward_recipient: "miner_genesis".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_genesis",
                occ,
            )
            .unwrap();

        let (canonical_header, canonical_hash) = mine_valid_header(
            &hasher,
            &genesis,
            1,
            genesis_hash,
            compute_block_merkle_root(&[], "miner_canonical", occ),
            1_700_000_120,
            target,
        );
        engine
            .submit_block(
                Block {
                    header: canonical_header,
                    reward_recipient: "miner_canonical".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_canonical",
                occ,
            )
            .unwrap();
        let canonical_miner_balance = engine.state.ledger.balance_of("miner_canonical");

        let (fork_header, fork_hash) = mine_valid_header(
            &hasher,
            &genesis,
            1,
            genesis_hash,
            compute_block_merkle_root(&[], "miner_fork", occ),
            1_700_000_121,
            target,
        );
        assert!(matches!(
            engine.submit_block(
                Block {
                    header: fork_header,
                    reward_recipient: "miner_fork".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_fork",
                occ,
            ),
            Err(ChainEngineError::ReorgFailed(_))
        ));

        let (fork_tip, fork_hash) = empty_block_for(
            &hasher,
            &genesis,
            2,
            fork_hash,
            1_700_000_241,
            "miner_fork_tip",
            occ,
        );
        engine
            .submit_block(fork_tip, &hasher, "miner_fork_tip", occ)
            .unwrap();

        assert_eq!(engine.tip_hash(), Some(fork_hash));
        assert_ne!(engine.tip_hash(), Some(canonical_hash));
        assert!(canonical_miner_balance > 0);
        assert_eq!(engine.state.ledger.balance_of("miner_canonical"), 0);
        assert!(engine.state.ledger.balance_of("miner_fork") > 0);
        assert!(engine.state.ledger.balance_of("miner_fork_tip") > 0);
    }

    #[test]
    fn failed_branch_reorg_rolls_back_state_and_preserves_canonical_tip() {
        let genesis = [0x22u8; 32];
        let hasher = MockRandomXHasher;
        let target = [0xFFu8; 32];

        let mut engine = ChainEngine::new(genesis, 1_000, 125);

        let occ = 0;
        let tx_occ = compute_objective_occupancy_ppm(1);
        let (genesis_header, genesis_hash) = mine_valid_header(
            &hasher,
            &genesis,
            0,
            [0u8; 32],
            compute_block_merkle_root(&[], "miner_genesis", occ),
            1_700_000_000,
            [0xFF; 32],
        );
        engine
            .submit_block(
                Block {
                    header: genesis_header,
                    reward_recipient: "miner_genesis".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_genesis",
                occ,
            )
            .unwrap();

        let (canonical_header, canonical_hash) = mine_valid_header(
            &hasher,
            &genesis,
            1,
            genesis_hash,
            compute_block_merkle_root(&[], "miner_canonical", occ),
            1_700_000_120,
            target,
        );
        engine
            .submit_block(
                Block {
                    header: canonical_header,
                    reward_recipient: "miner_canonical".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_canonical",
                occ,
            )
            .unwrap();

        let state_before = engine.state.clone();
        let tip_before = engine.tip_hash();
        assert_eq!(tip_before, Some(canonical_hash));

        let bad_tx = make_tx(&genesis, 90, 91, 1_000, genesis_hash, tx_occ);
        let bad_merkle =
            compute_block_merkle_root(std::slice::from_ref(&bad_tx), "miner_bad_fork", tx_occ);
        let (bad_header, bad_hash) = mine_valid_header(
            &hasher,
            &genesis,
            1,
            genesis_hash,
            bad_merkle,
            1_700_000_121,
            target,
        );
        assert!(matches!(
            engine.submit_block(
                Block {
                    header: bad_header,
                    reward_recipient: "miner_bad_fork".into(),
                    txs: vec![bad_tx],
                },
                &hasher,
                "miner_bad_fork",
                tx_occ,
            ),
            Err(ChainEngineError::ReorgFailed(_))
        ));
        let (bad_tip, _) = empty_block_for(
            &hasher,
            &genesis,
            2,
            bad_hash,
            1_700_000_241,
            "miner_bad_tip",
            0,
        );
        let result = engine.submit_block(bad_tip, &hasher, "miner_bad_tip", 0);

        assert!(matches!(
            result,
            Err(ChainEngineError::Chain(HybridChainError::Ledger(
                LedgerError::AccountNotFound(_)
            )))
        ));
        assert_eq!(engine.tip_hash(), tip_before);
        assert_eq!(engine.state.ledger.balances, state_before.ledger.balances);
        assert_eq!(engine.state.monetary, state_before.monetary);
    }

    fn empty_block(
        hasher: &MockRandomXHasher,
        genesis_seed: &Hash256,
        height: u64,
        parent_hash: Hash256,
        timestamp: u64,
        occupancy_ppm: u128,
    ) -> (Block, Hash256) {
        empty_block_for(
            hasher,
            genesis_seed,
            height,
            parent_hash,
            timestamp,
            "miner",
            occupancy_ppm,
        )
    }

    fn empty_block_for(
        hasher: &MockRandomXHasher,
        genesis_seed: &Hash256,
        height: u64,
        parent_hash: Hash256,
        timestamp: u64,
        reward_recipient: &str,
        occupancy_ppm: u128,
    ) -> (Block, Hash256) {
        let mut header = BlockHeader {
            version: 1,
            height,
            prev_block_hash: parent_hash,
            merkle_root: compute_block_merkle_root(&[], reward_recipient, occupancy_ppm),
            timestamp,
            difficulty_target: [0xFF; 32],
            nonce: 0,
        };
        loop {
            if header.verify_pow(hasher, genesis_seed).is_ok() {
                let hash = header.structural_digest();
                return (
                    Block {
                        header,
                        reward_recipient: reward_recipient.to_string(),
                        txs: Vec::new(),
                    },
                    hash,
                );
            }
            header.nonce = header.nonce.wrapping_add(1);
        }
    }

    #[test]
    fn hybrid_tx_digest_commits_to_antispam_challenge_fields() {
        let tx = HybridTx::Transparent {
            tx: test_transfer(&[0; 32], 1, 2, 1),
            challenge: AntiSpamChallenge {
                prev_block_hash: [1; 32],
                tx_digest: [2; 32],
                amount_atomic: 3,
                occupancy_ppm: 4,
            },
            nonce: 5,
        };
        let original_digest = hybrid_tx_digest(&tx);

        let mut changed = tx.clone();
        if let HybridTx::Transparent { challenge, .. } = &mut changed {
            challenge.amount_atomic += 1;
        }
        assert_ne!(original_digest, hybrid_tx_digest(&changed));

        let mut changed = tx;
        if let HybridTx::Transparent { challenge, .. } = &mut changed {
            challenge.occupancy_ppm += 1;
        }
        assert_ne!(original_digest, hybrid_tx_digest(&changed));
    }

    #[test]
    fn chain_engine_stores_genesis_parameters_and_block_occupancy() {
        let genesis_seed = [0xAA; 32];
        let occupancy_ppm = 0;
        let mut engine = ChainEngine::new(genesis_seed, 1_000, 125);
        let block = Block {
            header: BlockHeader {
                version: 1,
                height: 0,
                prev_block_hash: [0; 32],
                merkle_root: compute_block_merkle_root(&[], "miner", occupancy_ppm),
                timestamp: 1_700_000_000,
                difficulty_target: [0xFF; 32],
                nonce: 0,
            },
            reward_recipient: "miner".into(),
            txs: Vec::new(),
        };

        engine
            .submit_block(block, &MockRandomXHasher, "miner", occupancy_ppm)
            .unwrap();

        assert_eq!(engine.initial_supply_sul, 1_000);
        assert_eq!(engine.initial_emission_bps, 125);
        let tip = engine.tip_hash().unwrap();
        assert_eq!(engine.nodes[&tip].occupancy_ppm, occupancy_ppm);
    }

    #[test]
    fn reorganization_replays_with_original_genesis_monetary_parameters() {
        let genesis_seed = [0xA5; 32];
        let hasher = MockRandomXHasher;
        let mut engine = ChainEngine::new(genesis_seed, 1_000, 125);
        let (genesis_block, genesis_hash) =
            empty_block(&hasher, &genesis_seed, 0, [0; 32], 1_700_000_000, 0);
        engine
            .submit_block(genesis_block, &hasher, "miner", 0)
            .unwrap();

        let (canonical_child, _) =
            empty_block(&hasher, &genesis_seed, 1, genesis_hash, 1_700_000_120, 0);
        engine
            .submit_block(canonical_child, &hasher, "miner", 0)
            .unwrap();

        let (fork_child, fork_child_hash) =
            empty_block(&hasher, &genesis_seed, 1, genesis_hash, 1_700_000_121, 0);
        assert!(matches!(
            engine.submit_block(fork_child, &hasher, "miner", 0),
            Err(ChainEngineError::ReorgFailed(_))
        ));

        engine.state.monetary.quarter_start_supply = 2_000 * ATOMIC_UNITS_PER_SUL;
        engine.state.monetary.annual_emission_bps = 333;

        let (fork_tip, _) =
            empty_block(&hasher, &genesis_seed, 2, fork_child_hash, 1_700_000_241, 0);
        engine.submit_block(fork_tip, &hasher, "miner", 0).unwrap();

        assert_eq!(
            engine.state.monetary.quarter_start_supply,
            1_000 * ATOMIC_UNITS_PER_SUL
        );
        assert_eq!(engine.state.monetary.annual_emission_bps, 125);
        let tip = engine.tip_hash().unwrap();
        assert_eq!(engine.nodes[&tip].occupancy_ppm, 0);
    }

    #[test]
    fn mempool_rejects_duplicate_tx_and_tracks_key_images() {
        let mut mempool = Mempool::new(2);
        let transfer = test_transfer(crate::ledger::test_chain_id(), 1, 2, ATOMIC_UNITS_PER_SUL);
        let challenge = AntiSpamChallenge {
            prev_block_hash: [0x11; 32],
            tx_digest: transfer.digest(),
            amount_atomic: ATOMIC_UNITS_PER_SUL,
            occupancy_ppm: 500_000,
        };
        let tx = HybridTx::Transparent {
            tx: transfer,
            challenge,
            nonce: 0,
        };
        let nonce = solve_micro_pow(match &tx {
            HybridTx::Transparent { challenge, .. } => challenge,
            HybridTx::Confidential { challenge, .. } => challenge,
        });
        let tx = match tx {
            HybridTx::Transparent { tx, challenge, .. } => HybridTx::Transparent {
                tx,
                challenge,
                nonce,
            },
            other => other,
        };

        mempool
            .insert_tx(tx.clone(), crate::ledger::test_chain_id(), &[])
            .unwrap();
        assert!(matches!(
            mempool.insert_tx(tx.clone(), crate::ledger::test_chain_id(), &[]),
            Err(ChainEngineError::DuplicateTx(_))
        ));
        let HybridTx::Transparent {
            tx: transfer,
            mut challenge,
            ..
        } = tx
        else {
            unreachable!()
        };
        challenge.prev_block_hash = [0x12; 32];
        let changed_stamp = HybridTx::Transparent {
            tx: transfer,
            nonce: solve_micro_pow(&challenge),
            challenge,
        };
        assert!(matches!(
            mempool.insert_tx(changed_stamp, crate::ledger::test_chain_id(), &[]),
            Err(ChainEngineError::DuplicateTransparentAuthorization(_))
        ));
    }

    #[test]
    fn staged_multi_block_reorg_and_paginated_sync_converge() {
        let seed = [0x31u8; 32];
        let hasher = MockRandomXHasher;
        let occ = 0;
        let tx_occ = compute_objective_occupancy_ppm(1);
        let mut engine = ChainEngine::new(seed, 10_000_000, 125);
        let bob = test_account(2);
        let alice = test_account(1);

        let (gen_hdr, gen_hash) = mine_valid_header(
            &hasher,
            &seed,
            0,
            [0; 32],
            compute_block_merkle_root(&[], &bob, occ),
            1_700_000_000,
            [0xFF; 32],
        );
        engine
            .submit_block(
                Block {
                    header: gen_hdr,
                    reward_recipient: bob.clone(),
                    txs: Vec::new(),
                },
                &hasher,
                bob.clone(),
                occ,
            )
            .unwrap();

        let (pre_blk, pre_hash) =
            empty_block_for(&hasher, &seed, 1, gen_hash, 1_700_000_120, &alice, occ);
        engine
            .submit_block(pre_blk, &hasher, alice.clone(), occ)
            .unwrap();
        let alice_reward = engine.state.ledger.balance_of(&alice);
        let transfer_amount_atomic = alice_reward / 2;
        let transfer_discount =
            MonetaryState::calculate_tx_discount(transfer_amount_atomic, tx_occ);
        assert!(transfer_amount_atomic > 0);
        assert!(alice_reward >= transfer_amount_atomic + transfer_discount);

        let (canon_2, _canon_2_hash) =
            empty_block_for(&hasher, &seed, 2, pre_hash, 1_700_000_240, "canon_m2", occ);
        engine
            .submit_block(canon_2, &hasher, "canon_m2", occ)
            .unwrap();
        let bob_before_reorg = engine.state.ledger.balance_of(&bob);
        assert!(bob_before_reorg > 0);
        let transfer = test_transfer(&seed, 1, 2, transfer_amount_atomic);
        let challenge = AntiSpamChallenge {
            prev_block_hash: pre_hash,
            tx_digest: transfer.digest(),
            amount_atomic: transfer.amount_atomic,
            occupancy_ppm: OCCUPANCY_SCALE,
        };
        let nonce = solve_micro_pow(&challenge);
        let tx_b1 = HybridTx::Transparent {
            tx: transfer,
            challenge,
            nonce,
        };

        let (fork_2, fork_2_hash) = {
            let m = compute_block_merkle_root(std::slice::from_ref(&tx_b1), "fork_m2", tx_occ);
            let (h, hash) =
                mine_valid_header(&hasher, &seed, 2, pre_hash, m, 1_700_000_241, [0xFF; 32]);
            (
                Block {
                    header: h,
                    reward_recipient: "fork_m2".into(),
                    txs: vec![tx_b1],
                },
                hash,
            )
        };
        let (fork_3, fork_3_hash) = empty_block_for(
            &hasher,
            &seed,
            3,
            fork_2_hash,
            1_700_000_361,
            "fork_m3",
            occ,
        );

        engine.stage_block(fork_2, &hasher, tx_occ).unwrap();
        engine.stage_block(fork_3, &hasher, occ).unwrap();
        let report = engine.activate_chain(fork_3_hash, &hasher).unwrap();

        assert_eq!(engine.tip_hash(), Some(fork_3_hash));
        assert_eq!(report.block_hash, fork_3_hash);
        assert_eq!(
            engine.state.ledger.balance_of(&bob),
            bob_before_reorg + transfer_amount_atomic
        );
        assert_eq!(
            engine.state.ledger.balance_of(&alice),
            alice_reward - transfer_amount_atomic - transfer_discount
        );

        // Paginated synchronization in one-block batches for a new node.
        let mut follower = ChainEngine::new(seed, 10_000_000, 125);
        let mut locator: Vec<Hash256> = Vec::new();
        loop {
            let batch = engine.canonical_blocks_after(&locator, 1);
            if batch.is_empty() {
                break;
            }
            for info in batch {
                let recipient = info.block.reward_recipient.clone();
                follower
                    .submit_block(info.block, &hasher, recipient, info.occupancy_ppm)
                    .unwrap();
                locator = vec![info.hash];
            }
        }
        assert_eq!(follower.tip_hash(), engine.tip_hash());
        assert_eq!(follower.current_tip_work(), engine.current_tip_work());
    }
    #[test]
    fn failed_branch_reorg_rolls_back_spent_key_images_and_insufficient_balance() {
        let genesis = [0x44u8; 32];
        let hasher = MockRandomXHasher;
        let target = [0xFFu8; 32];
        let occ = 0;
        let tx_occ = compute_objective_occupancy_ppm(1);

        let mut engine = ChainEngine::new(genesis, 1_000, 125);
        let sender = test_account(1);
        let receiver = test_account(2);
        engine
            .state
            .ledger
            .set_balance(sender.clone(), 5 * ATOMIC_UNITS_PER_SUL);
        engine
            .state
            .ledger
            .set_balance(receiver, ATOMIC_UNITS_PER_SUL);

        let (gen_hdr, gen_hash) = mine_valid_header(
            &hasher,
            &genesis,
            0,
            [0; 32],
            compute_block_merkle_root(&[], "miner_gen", occ),
            1_700_000_000,
            target,
        );
        engine
            .submit_block(
                Block {
                    header: gen_hdr,
                    reward_recipient: "miner_gen".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_gen",
                occ,
            )
            .unwrap();

        let (canon_1, _) = empty_block_for(
            &hasher,
            &genesis,
            1,
            gen_hash,
            1_700_000_120,
            "miner_c1",
            occ,
        );
        engine
            .submit_block(canon_1, &hasher, "miner_c1", occ)
            .unwrap();

        let tip_before = engine.tip_hash();
        let work_before = engine.current_tip_work();
        let state_before = engine.state.clone();

        // The competing branch contains a transfer that exceeds the sender's balance.
        let overdraw_tx = make_tx(&genesis, 1, 2, 500, gen_hash, OCCUPANCY_SCALE);
        let fork_merkle =
            compute_block_merkle_root(std::slice::from_ref(&overdraw_tx), "miner_f1", tx_occ);
        let (fork_1_hdr, fork_1_hash) = mine_valid_header(
            &hasher,
            &genesis,
            1,
            gen_hash,
            fork_merkle,
            1_700_000_121,
            target,
        );

        assert!(matches!(
            engine.submit_block(
                Block {
                    header: fork_1_hdr,
                    reward_recipient: "miner_f1".into(),
                    txs: vec![overdraw_tx],
                },
                &hasher,
                "miner_f1",
                tx_occ,
            ),
            Err(ChainEngineError::ReorgFailed(_))
        ));

        let (fork_2, _) = empty_block_for(
            &hasher,
            &genesis,
            2,
            fork_1_hash,
            1_700_000_241,
            "miner_f2",
            occ,
        );
        let result = engine.submit_block(fork_2, &hasher, "miner_f2", occ);
        assert!(result.is_err());

        assert_eq!(engine.tip_hash(), tip_before);
        assert_eq!(engine.current_tip_work(), work_before);
        assert_eq!(engine.state.ledger.balances, state_before.ledger.balances);
        assert_eq!(engine.state.monetary, state_before.monetary);
        assert_eq!(engine.state.spent_key_images, state_before.spent_key_images);
    }

    #[test]
    fn mempool_prunes_stale_anchors_outside_window_on_block_submission() {
        let seed = [0x55u8; 32];
        let hasher = MockRandomXHasher;
        let occ = 0;
        let mut engine = ChainEngine::new(seed, 1_000, 125);

        let (gen_hdr, gen_hash) = mine_valid_header(
            &hasher,
            &seed,
            0,
            [0; 32],
            compute_block_merkle_root(&[], "miner_gen", occ),
            1_700_000_000,
            [0xFF; 32],
        );
        engine
            .submit_block(
                Block {
                    header: gen_hdr,
                    reward_recipient: "miner_gen".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_gen",
                occ,
            )
            .unwrap();

        let stale_tx = make_tx(&seed, 1, 2, 1, gen_hash, occ);
        let recent = engine.recent_block_hashes();
        engine
            .mempool
            .insert_tx(stale_tx, &engine.genesis_seed, &recent)
            .unwrap();
        assert_eq!(engine.mempool.len(), 1);

        let mut prev_hash = gen_hash;
        let mut ts = 1_700_000_000u64;
        let blocks_needed = ANTI_SPAM_ANCHOR_WINDOW_BLOCKS + 2;
        for height in 1..=blocks_needed {
            ts += 120;
            let (blk, h) = empty_block(&hasher, &seed, height, prev_hash, ts, occ);
            engine.submit_block(blk, &hasher, "miner", occ).unwrap();
            prev_hash = h;
        }

        assert_eq!(engine.mempool.len(), 0);
        let updated_recent = engine.recent_block_hashes();
        let expired_retry = make_tx(&seed, 1, 2, 1, gen_hash, occ);
        assert!(matches!(
            engine
                .mempool
                .insert_tx(expired_retry, &engine.genesis_seed, &updated_recent),
            Err(ChainEngineError::InvalidAnchorWindow)
        ));

        let reorg_stale_tx = make_tx(&seed, 1, 2, 1, prev_hash, occ);
        engine
            .mempool
            .insert_tx(reorg_stale_tx, &engine.genesis_seed, &updated_recent)
            .unwrap();
        assert_eq!(engine.mempool.len(), 1);

        let mut fork_parent = gen_hash;
        for height in 1..=blocks_needed + 1 {
            let timestamp = 1_700_000_001 + height * 120;
            let (block, hash) = empty_block_for(
                &hasher,
                &seed,
                height,
                fork_parent,
                timestamp,
                "fork_miner",
                occ,
            );
            engine.stage_block(block, &hasher, occ).unwrap();
            fork_parent = hash;
        }

        engine.activate_chain(fork_parent, &hasher).unwrap();
        assert_eq!(engine.tip_hash(), Some(fork_parent));
        assert!(!engine.recent_block_hashes().contains(&prev_hash));
        assert_eq!(engine.mempool.len(), 0);
    }
    #[test]
    fn stage_and_submit_reject_unsupported_header_version() {
        let seed = [0x66u8; 32];
        let hasher = MockRandomXHasher;
        let occ = 0;
        let mut engine = ChainEngine::new(seed, 1_000, 125);

        let invalid_version_block = Block {
            header: BlockHeader {
                version: 99,
                height: 0,
                prev_block_hash: [0; 32],
                merkle_root: compute_block_merkle_root(&[], "miner", occ),
                timestamp: 1_700_000_000,
                difficulty_target: [0xFF; 32],
                nonce: 0,
            },
            reward_recipient: "miner".into(),
            txs: Vec::new(),
        };

        assert!(matches!(
            engine.submit_block(invalid_version_block.clone(), &hasher, "miner", occ),
            Err(ChainEngineError::Consensus(
                ConsensusError::UnsupportedHeaderVersion {
                    expected: 1,
                    actual: 99,
                }
            ))
        ));
        assert!(matches!(
            engine.stage_block(invalid_version_block, &hasher, occ),
            Err(ChainEngineError::Consensus(
                ConsensusError::UnsupportedHeaderVersion {
                    expected: 1,
                    actual: 99,
                }
            ))
        ));

        let genesis = block_with_txs(&seed, 0, [0; 32], 1_700_000_000, "miner", vec![]);
        let genesis_hash = submit_test_block(&mut engine, genesis);
        for version in [0, 2, u32::MAX] {
            let mut child = block_with_txs(&seed, 1, genesis_hash, 1_700_000_120, "miner", vec![]);
            child.header.version = version;
            let expected = ChainEngineError::Consensus(ConsensusError::UnsupportedHeaderVersion {
                expected: crate::pow_randomx::BLOCK_HEADER_VERSION_V1,
                actual: version,
            });
            assert_eq!(
                engine
                    .submit_block(child.clone(), &hasher, "miner", occ)
                    .unwrap_err(),
                expected
            );
            assert_eq!(
                engine.stage_block(child, &hasher, occ).unwrap_err(),
                expected
            );
        }
    }

    #[test]
    fn reorg_and_snapshot_reject_stored_unsupported_header_version() {
        let seed = [0x67; 32];
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        let genesis = block_with_txs(&seed, 0, [0; 32], 1_700_000_000, "miner", vec![]);
        let genesis_hash = submit_test_block(&mut engine, genesis);
        let child = block_with_txs(&seed, 1, genesis_hash, 1_700_000_120, "miner", vec![]);
        let staged_hash = engine.stage_block(child, &MockRandomXHasher, 0).unwrap();
        let mut node = engine.nodes.remove(&staged_hash).unwrap();
        node.block.header.version = 2;
        node.hash = node.block.header.structural_digest();
        let invalid_hash = node.hash;
        engine.nodes.insert(invalid_hash, node);
        let before = engine.state.clone();
        let canonical_before = engine.canonical_hashes.clone();

        assert_eq!(
            engine
                .activate_chain(invalid_hash, &MockRandomXHasher)
                .unwrap_err(),
            ChainEngineError::Consensus(ConsensusError::UnsupportedHeaderVersion {
                expected: crate::pow_randomx::BLOCK_HEADER_VERSION_V1,
                actual: 2,
            })
        );
        assert_eq!(engine.canonical_hashes, canonical_before);
        assert_eq!(engine.state.ledger.balances, before.ledger.balances);
        assert_eq!(engine.state.monetary, before.monetary);

        let directory = std::env::temp_dir().join(format!(
            "sul_invalid_header_snapshot_{}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let store = crate::persistence::DiskStore::new(&directory).unwrap();
        engine.canonical_hashes.push(invalid_hash);
        store.save_engine_snapshot(&engine).unwrap();
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(crate::persistence::PersistenceError::SemanticValidation(reason))
                if reason.contains("unsupported block header version")
        ));
        assert!(matches!(
            store.load_and_verify_engine_snapshot(&MockRandomXHasher),
            Err(crate::persistence::PersistenceError::SemanticValidation(reason))
                if reason.contains("unsupported block header version")
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reorg_reinserts_valid_orphan_txs_and_drops_invalid_ones() {
        let seed = [0x77u8; 32];
        let hasher = MockRandomXHasher;
        let empty_occ = 0;
        let one_tx_occ = compute_objective_occupancy_ppm(1);
        let two_tx_occ = compute_objective_occupancy_ppm(2);
        let mut engine = ChainEngine::new(seed, 100_000_000_000, 125);

        let sender = test_account(1);
        let valid_receiver = test_account(2);

        // Create the genesis block at height zero.
        let (gen_hdr, gen_hash) = mine_valid_header(
            &hasher,
            &seed,
            0,
            [0; 32],
            compute_block_merkle_root(&[], &sender, empty_occ),
            1_700_000_000,
            [0xFF; 32],
        );
        engine
            .submit_block(
                Block {
                    header: gen_hdr,
                    reward_recipient: sender.clone(),
                    txs: Vec::new(),
                },
                &hasher,
                sender.clone(),
                empty_occ,
            )
            .unwrap();

        let initial_sender_balance = engine.state.ledger.balance_of(&sender);
        // The canonical block includes transactions of different amounts from the genesis miner.
        let valid_orphan_tx = make_tx(&seed, 1, 2, 10, gen_hash, OCCUPANCY_SCALE);
        let overdraw_orphan_tx = make_tx(&seed, 1, 2, 900, gen_hash, OCCUPANCY_SCALE);
        let canon_1_txs = vec![valid_orphan_tx.clone(), overdraw_orphan_tx];
        let canon_1_mr = compute_block_merkle_root(&canon_1_txs, &valid_receiver, two_tx_occ);
        let (canon_1_hdr, canon_1_hash) = mine_valid_header(
            &hasher,
            &seed,
            1,
            gen_hash,
            canon_1_mr,
            1_700_000_120,
            [0xFF; 32],
        );
        engine
            .submit_block(
                Block {
                    header: canon_1_hdr,
                    reward_recipient: valid_receiver.clone(),
                    txs: canon_1_txs,
                },
                &hasher,
                valid_receiver.clone(),
                two_tx_occ,
            )
            .unwrap();
        assert_eq!(engine.tip_hash(), Some(canon_1_hash));
        assert_eq!(engine.mempool.len(), 0);

        // Spend down the genesis miner's balance so only the smaller orphan remains affordable.
        let drain_amount_sul = initial_sender_balance / ATOMIC_UNITS_PER_SUL - 100;
        let drain_tx = make_tx(&seed, 1, 2, drain_amount_sul, gen_hash, OCCUPANCY_SCALE);
        let fork_1_txs = vec![drain_tx];

        // The competing branch must add a second block to exceed canonical chainwork.
        let fork_target = [0xFFu8; 32];

        let (fork_1_hdr, fork_1_hash) = mine_valid_header(
            &hasher,
            &seed,
            1,
            gen_hash,
            compute_block_merkle_root(&fork_1_txs, &valid_receiver, one_tx_occ),
            1_700_000_121,
            fork_target,
        );
        assert!(matches!(
            engine.submit_block(
                Block {
                    header: fork_1_hdr,
                    reward_recipient: valid_receiver.clone(),
                    txs: fork_1_txs,
                },
                &hasher,
                valid_receiver,
                one_tx_occ,
            ),
            Err(ChainEngineError::ReorgFailed(_))
        ));

        let (fork_2_hdr, fork_2_hash) = mine_valid_header(
            &hasher,
            &seed,
            2,
            fork_1_hash,
            compute_block_merkle_root(&[], "miner_f2", empty_occ),
            1_700_000_241,
            fork_target,
        );
        engine
            .submit_block(
                Block {
                    header: fork_2_hdr,
                    reward_recipient: "miner_f2".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner_f2",
                empty_occ,
            )
            .unwrap();

        assert_eq!(engine.tip_hash(), Some(fork_2_hash));
        let sender_balance = engine.state.ledger.balance_of(&sender);
        assert!(sender_balance >= 10 * ATOMIC_UNITS_PER_SUL);
        assert!(sender_balance < 900 * ATOMIC_UNITS_PER_SUL);
        // Only the valid orphan transaction should return to the mempool.
        assert_eq!(engine.mempool.len(), 1);
        let expected_valid_id = hybrid_tx_digest(&valid_orphan_tx);
        assert!(engine.mempool.contains_tx(&expected_valid_id));
    }
}
