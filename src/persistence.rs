use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::chain_engine::{
    block_transaction_ids, compute_objective_occupancy_ppm, Block, ChainEngine, StoredBlockInfo,
    MAX_BLOCK_TXS,
};
use crate::chain_state::HybridChainState;
use crate::monetary::OCCUPANCY_SCALE;
use crate::params::ANTI_SPAM_ANCHOR_WINDOW_BLOCKS;
use crate::pow_randomx::{BlockHeader, Hash256, RandomXHasher};

const SNAPSHOT_FILE: &str = "state_snapshot.bin";
const BLOCKS_DIRECTORY: &str = "blocks";
const FILE_MAGIC: &[u8; 8] = b"SULPERS1";
const BLOCK_SCHEMA_VERSION: u32 = 4;
const SNAPSHOT_SCHEMA_VERSION: u32 = 5;
const HEADER_SIZE: usize = FILE_MAGIC.len() + 4 + 8;
const CHECKSUM_SIZE: usize = 32;
static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum PersistenceError {
    Io(io::Error),
    Serialization(String),
    UnsupportedVersion(u32),
    MigrationRequired { from: u32, to: u32 },
    InvalidFile,
    BlockHashMismatch { expected: Hash256, actual: Hash256 },
    CorruptedChecksum { expected: Hash256, actual: Hash256 },
    SemanticValidation(String),
    MissingFile(PathBuf),
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Serialization(message) => write!(formatter, "serialization error: {message}"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported persistence version: {version}")
            }
            Self::MigrationRequired { from, to } => {
                write!(
                    formatter,
                    "persistence schema migration required from version {from} to {to}"
                )
            }
            Self::InvalidFile => write!(formatter, "invalid or truncated persistence file"),
            Self::BlockHashMismatch { expected, actual } => write!(
                formatter,
                "block hash mismatch: requested {}, decoded {}",
                hex_hash(expected),
                hex_hash(actual)
            ),
            Self::CorruptedChecksum { expected, actual } => write!(
                formatter,
                "BLAKE3 checksum mismatch: expected {}, got {}",
                hex_hash(expected),
                hex_hash(actual)
            ),
            Self::SemanticValidation(reason) => {
                write!(formatter, "snapshot semantic validation failed: {reason}")
            }
            Self::MissingFile(path) => write!(formatter, "missing file: {}", path.display()),
        }
    }
}

impl std::error::Error for PersistenceError {}

#[derive(Debug, Clone)]
pub struct DiskStore {
    root: PathBuf,
}

impl DiskStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, PersistenceError> {
        let root = root.as_ref().to_path_buf();
        let blocks_dir = root.join(BLOCKS_DIRECTORY);
        fs::create_dir_all(&blocks_dir).map_err(PersistenceError::Io)?;
        cleanup_stale_temp_files(&root)?;
        cleanup_stale_temp_files(&blocks_dir)?;
        Ok(Self { root })
    }

    pub fn write_block(&self, hash: &Hash256, block: &Block) -> Result<(), PersistenceError> {
        let actual = block.header.structural_digest();
        if actual != *hash {
            return Err(PersistenceError::BlockHashMismatch {
                expected: *hash,
                actual,
            });
        }
        let payload = bincode::serialize(block)
            .map_err(|error| PersistenceError::Serialization(error.to_string()))?;
        self.write_framed(&self.block_path(hash), &payload, BLOCK_SCHEMA_VERSION)
    }

    pub fn read_block(&self, hash: &Hash256) -> Result<Block, PersistenceError> {
        let path = self.block_path(hash);
        let (version, payload) = self.read_framed_any_version(&path)?;
        if version != BLOCK_SCHEMA_VERSION {
            return Err(PersistenceError::UnsupportedVersion(version));
        }
        let block: Block = bincode::deserialize(&payload)
            .map_err(|error| PersistenceError::Serialization(error.to_string()))?;
        let actual = block.header.structural_digest();
        if actual != *hash {
            return Err(PersistenceError::BlockHashMismatch {
                expected: *hash,
                actual,
            });
        }
        Ok(block)
    }

    pub fn save_engine_snapshot(&self, engine: &ChainEngine) -> Result<(), PersistenceError> {
        let payload = bincode::serialize(engine)
            .map_err(|error| PersistenceError::Serialization(error.to_string()))?;
        self.write_framed(
            &self.root.join(SNAPSHOT_FILE),
            &payload,
            SNAPSHOT_SCHEMA_VERSION,
        )
    }

    /// Validates canonical history and state, but does not verify actual proof of work.
    ///
    /// For PoW verification, use `load_and_verify_engine_snapshot` with a real hasher.
    pub fn load_engine_snapshot(&self) -> Result<ChainEngine, PersistenceError> {
        let engine = self.deserialize_snapshot_raw()?;
        let canonical_blocks = validate_canonical_structure(&engine)?;
        replay_canonical_blocks(&engine, &canonical_blocks, &SnapshotReplayHasher)?;
        Ok(engine)
    }

    /// Validates canonical history, state and PoW using the supplied hasher.
    ///
    /// Full RandomX verification requires a real RandomX hasher.
    pub fn load_and_verify_engine_snapshot<H: RandomXHasher>(
        &self,
        hasher: &H,
    ) -> Result<ChainEngine, PersistenceError> {
        let engine = self.deserialize_snapshot_raw()?;
        let canonical_blocks = validate_canonical_structure(&engine)?;
        replay_canonical_blocks(&engine, &canonical_blocks, hasher)?;
        Ok(engine)
    }

    fn deserialize_snapshot_raw(&self) -> Result<ChainEngine, PersistenceError> {
        let path = self.root.join(SNAPSHOT_FILE);
        let (version, payload) = self.read_framed_any_version(&path)?;
        if version == SNAPSHOT_SCHEMA_VERSION {
            return bincode::deserialize(&payload)
                .map_err(|error| PersistenceError::Serialization(error.to_string()));
        }
        if version < SNAPSHOT_SCHEMA_VERSION {
            return Err(PersistenceError::MigrationRequired {
                from: version,
                to: SNAPSHOT_SCHEMA_VERSION,
            });
        }
        Err(PersistenceError::UnsupportedVersion(version))
    }

    fn block_path(&self, hash: &Hash256) -> PathBuf {
        self.root
            .join(BLOCKS_DIRECTORY)
            .join(format!("{}.bin", hex_hash(hash)))
    }

    fn write_framed(
        &self,
        path: &Path,
        payload: &[u8],
        version: u32,
    ) -> Result<(), PersistenceError> {
        let len = u64::try_from(payload.len()).map_err(|_| PersistenceError::InvalidFile)?;
        let mut frame = Vec::with_capacity(HEADER_SIZE + payload.len() + CHECKSUM_SIZE);
        frame.extend_from_slice(FILE_MAGIC);
        frame.extend_from_slice(&version.to_le_bytes());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(payload);
        let checksum = blake3::hash(&frame);
        frame.extend_from_slice(checksum.as_bytes());

        let parent = path.parent().ok_or(PersistenceError::InvalidFile)?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(PersistenceError::InvalidFile)?;
        let (temp_path, mut file) = loop {
            let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let temp_path = parent.join(format!(
                ".{file_name}.{}.{}.tmp",
                std::process::id(),
                sequence
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
            {
                Ok(file) => break (temp_path, file),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(PersistenceError::Io(error)),
            }
        };

        let write_result = file.write_all(&frame).and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(PersistenceError::Io(error));
        }
        if let Err(error) = fs::rename(&temp_path, path) {
            let _ = fs::remove_file(&temp_path);
            return Err(PersistenceError::Io(error));
        }
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    fn read_framed_any_version(&self, path: &Path) -> Result<(u32, Vec<u8>), PersistenceError> {
        let frame = fs::read(path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                PersistenceError::MissingFile(path.to_path_buf())
            } else {
                PersistenceError::Io(error)
            }
        })?;

        if frame.len() < HEADER_SIZE + CHECKSUM_SIZE || &frame[..8] != FILE_MAGIC {
            return Err(PersistenceError::InvalidFile);
        }
        let version = u32::from_le_bytes(
            frame[8..12]
                .try_into()
                .map_err(|_| PersistenceError::InvalidFile)?,
        );
        let payload_len = u64::from_le_bytes(
            frame[12..20]
                .try_into()
                .map_err(|_| PersistenceError::InvalidFile)?,
        );
        let payload_len =
            usize::try_from(payload_len).map_err(|_| PersistenceError::InvalidFile)?;
        let expected_len = HEADER_SIZE
            .checked_add(payload_len)
            .and_then(|length| length.checked_add(CHECKSUM_SIZE))
            .ok_or(PersistenceError::InvalidFile)?;
        if frame.len() != expected_len {
            return Err(PersistenceError::InvalidFile);
        }

        let checksum_start = HEADER_SIZE + payload_len;
        let expected: Hash256 = frame[checksum_start..]
            .try_into()
            .map_err(|_| PersistenceError::InvalidFile)?;
        let actual = *blake3::hash(&frame[..checksum_start]).as_bytes();
        if expected != actual {
            return Err(PersistenceError::CorruptedChecksum { expected, actual });
        }
        Ok((version, frame[HEADER_SIZE..checksum_start].to_vec()))
    }
}

fn validate_canonical_structure(
    engine: &ChainEngine,
) -> Result<Vec<StoredBlockInfo>, PersistenceError> {
    let hashes = engine.canonical_hashes();
    match (engine.tip_hash(), hashes.last().copied()) {
        (None, None) => {}
        (Some(tip), Some(last)) if tip == last => {}
        _ => {
            return Err(PersistenceError::SemanticValidation(
                "tip_hash does not match canonical_hashes tip".into(),
            ));
        }
    }

    let mut blocks = Vec::with_capacity(hashes.len());
    let mut expected_prev: Option<Hash256> = None;

    for (index, hash) in hashes.iter().enumerate() {
        let info = engine.stored_block_info(hash).ok_or_else(|| {
            PersistenceError::SemanticValidation(format!(
                "canonical block {} missing from node store",
                hex_hash(hash)
            ))
        })?;

        info.block.header.validate_version().map_err(|error| {
            PersistenceError::SemanticValidation(format!(
                "invalid header version at canonical index {index}: {error}"
            ))
        })?;

        let actual_digest = info.block.header.structural_digest();
        if actual_digest != info.hash || info.hash != *hash {
            return Err(PersistenceError::SemanticValidation(format!(
                "block digest mismatch at canonical index {index}"
            )));
        }

        if info.block.header.height != index as u64 {
            return Err(PersistenceError::SemanticValidation(format!(
                "unexpected height {} at canonical index {index}",
                info.block.header.height
            )));
        }

        if info.parent_hash != expected_prev {
            return Err(PersistenceError::SemanticValidation(format!(
                "broken parent link at canonical height {}",
                info.block.header.height
            )));
        }

        if info.block.txs.len() > MAX_BLOCK_TXS {
            return Err(PersistenceError::SemanticValidation(format!(
                "too many transactions at height {}: {} > {}",
                info.block.header.height,
                info.block.txs.len(),
                MAX_BLOCK_TXS
            )));
        }

        if info.occupancy_ppm > OCCUPANCY_SCALE {
            return Err(PersistenceError::SemanticValidation(format!(
                "invalid occupancy_ppm {} at height {}",
                info.occupancy_ppm, info.block.header.height
            )));
        }

        let expected_occupancy = compute_objective_occupancy_ppm(info.block.txs.len());
        if info.occupancy_ppm != expected_occupancy {
            return Err(PersistenceError::SemanticValidation(format!(
                "objective occupancy mismatch at height {}: expected {}, got {}",
                info.block.header.height, expected_occupancy, info.occupancy_ppm
            )));
        }

        info.block
            .verify_merkle_root(info.occupancy_ppm)
            .map_err(|err| {
                PersistenceError::SemanticValidation(format!(
                    "merkle root verification failed at height {}: {err}",
                    info.block.header.height
                ))
            })?;

        expected_prev = Some(*hash);
        blocks.push(info);
    }

    Ok(blocks)
}

fn replay_canonical_blocks<H: RandomXHasher>(
    engine: &ChainEngine,
    canonical_blocks: &[StoredBlockInfo],
    hasher: &H,
) -> Result<(), PersistenceError> {
    let mut replayed =
        HybridChainState::new(engine.initial_supply_sul, engine.initial_emission_bps);
    let mut prev_header: Option<BlockHeader> = None;
    let mut recent_hashes: Vec<Hash256> = Vec::new();
    let mut confirmed_tx_ids = HashSet::new();
    let window = ANTI_SPAM_ANCHOR_WINDOW_BLOCKS as usize;

    for info in canonical_blocks {
        let block_ids = block_transaction_ids(&info.block.txs, &confirmed_tx_ids)
            .map_err(|error| PersistenceError::SemanticValidation(error.to_string()))?;
        engine
            .validate_header_consensus(&info.block.header)
            .map_err(|error| {
                PersistenceError::SemanticValidation(format!(
                    "header consensus validation failed at height {}: {error}",
                    info.block.header.height
                ))
            })?;
        info.block
            .header
            .verify_pow(hasher, &engine.genesis_seed)
            .map_err(|err| {
                PersistenceError::SemanticValidation(format!(
                    "PoW replay failed at height {}: {err}",
                    info.block.header.height
                ))
            })?;

        replayed
            .apply_hybrid_block(
                prev_header.as_ref(),
                &info.block.header,
                hasher,
                &engine.genesis_seed,
                &info.block.txs,
                &recent_hashes,
                info.block.reward_recipient.clone(),
                info.occupancy_ppm,
            )
            .map_err(|err| {
                PersistenceError::SemanticValidation(format!(
                    "state replay failed at height {}: {err}",
                    info.block.header.height
                ))
            })?;

        confirmed_tx_ids.extend(block_ids);
        prev_header = Some(info.block.header.clone());
        recent_hashes.push(info.hash);
        if recent_hashes.len() > window {
            recent_hashes.remove(0);
        }
    }

    if replayed.ledger.balances != engine.state.ledger.balances
        || replayed.monetary != engine.state.monetary
        || replayed.spent_key_images != engine.state.spent_key_images
        || replayed.valid_outputs != engine.state.valid_outputs
        || replayed.consumed_transparent_authorizations
            != engine.state.consumed_transparent_authorizations
    {
        return Err(PersistenceError::SemanticValidation(
            "replayed state does not match snapshot state".into(),
        ));
    }

    Ok(())
}

struct SnapshotReplayHasher;

impl RandomXHasher for SnapshotReplayHasher {
    fn hash_block(&self, _seed: &Hash256, _header_bytes: &[u8]) -> Result<Hash256, String> {
        Ok([0; 32])
    }
}

fn cleanup_stale_temp_files(dir: &Path) -> Result<(), PersistenceError> {
    let entries = fs::read_dir(dir).map_err(PersistenceError::Io)?;
    for entry in entries {
        let entry = entry.map_err(PersistenceError::Io)?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with('.') && name.ends_with(".tmp"))
        {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

fn hex_hash(hash: &Hash256) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_engine::{compute_block_merkle_root, Block, ChainEngine};
    use crate::params::{
        BLOCKS_PER_QUARTER, BLOCK_TIME_SECONDS, DIFFICULTY_RETARGET_WINDOW_BLOCKS,
    };
    use crate::pow_randomx::{BlockHeader, MockRandomXHasher};

    fn temp_dir(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("sul_persist_test_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn empty_chain(blocks: u64) -> ChainEngine {
        let seed = [0xD1; 32];
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        for height in 0..blocks {
            let header = BlockHeader {
                version: crate::pow_randomx::BLOCK_HEADER_VERSION_V1,
                height,
                prev_block_hash: engine.tip_hash().unwrap_or([0; 32]),
                merkle_root: compute_block_merkle_root(&[], "miner", 0),
                timestamp: 1_700_000_000 + height * BLOCK_TIME_SECONDS,
                difficulty_target: engine.expected_next_difficulty_target().unwrap(),
                nonce: 0,
            };
            engine
                .submit_block(
                    Block {
                        header,
                        reward_recipient: "miner".into(),
                        txs: Vec::new(),
                    },
                    &SnapshotReplayHasher,
                    "miner",
                    0,
                )
                .unwrap();
        }
        engine
    }

    fn save_with_rewritten_tip(store: &DiskStore, engine: &ChainEngine, replacement: &BlockHeader) {
        let original = engine.tip_header().unwrap();
        let old_hash = original.structural_digest();
        let new_hash = replacement.structural_digest();
        let mut payload = bincode::serialize(engine).unwrap();
        let old_header = original.to_bytes();
        let new_header = replacement.to_bytes();
        let positions: Vec<_> = payload
            .windows(old_header.len())
            .enumerate()
            .filter_map(|(index, bytes)| (bytes == old_header).then_some(index))
            .collect();
        assert_eq!(positions.len(), 1);
        let start = positions[0];
        payload[start..start + old_header.len()].copy_from_slice(&new_header);
        let hash_positions: Vec<_> = payload
            .windows(old_hash.len())
            .enumerate()
            .filter_map(|(index, bytes)| (bytes == old_hash).then_some(index))
            .collect();
        assert_eq!(hash_positions.len(), 3);
        for start in hash_positions {
            payload[start..start + old_hash.len()].copy_from_slice(&new_hash);
        }
        store
            .write_framed(
                &store.root.join(SNAPSHOT_FILE),
                &payload,
                SNAPSHOT_SCHEMA_VERSION,
            )
            .unwrap();
    }

    #[test]
    fn snapshot_replay_checks_header_history_and_retarget() {
        let dir = temp_dir("header_history");
        let store = DiskStore::new(&dir).unwrap();
        let engine = empty_chain(2);
        store.save_engine_snapshot(&engine).unwrap();
        store.load_engine_snapshot().unwrap();
        store
            .load_and_verify_engine_snapshot(&SnapshotReplayHasher)
            .unwrap();

        let parent = engine
            .header_by_hash(&engine.canonical_hashes()[0])
            .unwrap();
        let mut bad_mtp = engine.tip_header().unwrap().clone();
        bad_mtp.timestamp = parent.timestamp;
        save_with_rewritten_tip(&store, &engine, &bad_mtp);
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(PersistenceError::SemanticValidation(reason))
                if reason.contains("median time past")
        ));

        let mut bad_link = engine.tip_header().unwrap().clone();
        bad_link.prev_block_hash = [0; 32];
        save_with_rewritten_tip(&store, &engine, &bad_link);
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(PersistenceError::SemanticValidation(reason))
                if reason.contains("header consensus validation")
        ));

        let mut bad_target = engine.tip_header().unwrap().clone();
        bad_target.difficulty_target = [0x7f; 32];
        save_with_rewritten_tip(&store, &engine, &bad_target);
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(PersistenceError::SemanticValidation(reason))
                if reason.contains("difficulty target does not match")
        ));

        let retarget_chain = empty_chain(DIFFICULTY_RETARGET_WINDOW_BLOCKS + 1);
        store.save_engine_snapshot(&retarget_chain).unwrap();
        store.load_engine_snapshot().unwrap();
        let mut bad_retarget = retarget_chain.tip_header().unwrap().clone();
        let parent = retarget_chain
            .header_by_hash(&bad_retarget.prev_block_hash)
            .unwrap();
        assert_ne!(bad_retarget.difficulty_target, parent.difficulty_target);
        bad_retarget.difficulty_target = parent.difficulty_target;
        save_with_rewritten_tip(&store, &retarget_chain, &bad_retarget);
        assert!(matches!(
            store.load_and_verify_engine_snapshot(&SnapshotReplayHasher),
            Err(PersistenceError::SemanticValidation(reason))
                if reason.contains("difficulty target does not match")
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn full_snapshot_verification_rejects_invalid_pow() {
        let dir = temp_dir("invalid_pow");
        let store = DiskStore::new(&dir).unwrap();
        let seed = [0xD2; 32];
        let hasher = MockRandomXHasher;
        let mut engine = ChainEngine::new(seed, 1_000, 125);
        let mut header = BlockHeader {
            version: crate::pow_randomx::BLOCK_HEADER_VERSION_V1,
            height: 0,
            prev_block_hash: [0; 32],
            merkle_root: compute_block_merkle_root(&[], "miner", 0),
            timestamp: 1_700_000_000,
            difficulty_target: [0x7f; 32],
            nonce: 0,
        };
        while header.verify_pow(&hasher, &seed).is_err() {
            header.nonce += 1;
        }
        engine
            .submit_block(
                Block {
                    header: header.clone(),
                    reward_recipient: "miner".into(),
                    txs: Vec::new(),
                },
                &hasher,
                "miner",
                0,
            )
            .unwrap();
        store.save_engine_snapshot(&engine).unwrap();
        store.load_and_verify_engine_snapshot(&hasher).unwrap();

        while header.verify_pow(&hasher, &seed).is_ok() {
            header.nonce += 1;
        }
        save_with_rewritten_tip(&store, &engine, &header);
        store.load_engine_snapshot().unwrap();
        assert!(matches!(
            store.load_and_verify_engine_snapshot(&hasher),
            Err(PersistenceError::SemanticValidation(reason))
                if reason.contains("PoW replay failed") && reason.contains("exceeds")
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn snapshot_roundtrip_and_corruption_detection() {
        let dir = temp_dir("roundtrip");
        let store = DiskStore::new(&dir).unwrap();
        let engine = ChainEngine::new([0xAA; 32], 1_000, 125);
        store.save_engine_snapshot(&engine).unwrap();

        let restored = store.load_engine_snapshot().unwrap();
        assert_eq!(restored.genesis_seed, engine.genesis_seed);
        assert_eq!(restored.initial_supply_sul, engine.initial_supply_sul);
        assert!(restored.state.valid_outputs.is_empty());

        let snapshot = dir.join(SNAPSHOT_FILE);
        let mut bytes = fs::read(&snapshot).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        fs::write(snapshot, bytes).unwrap();
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(PersistenceError::CorruptedChecksum { .. })
        ));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_snapshot_is_reported() {
        let dir = temp_dir("missing");
        let store = DiskStore::new(&dir).unwrap();
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(PersistenceError::MissingFile(_))
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn block_roundtrip_preserves_committed_reward_recipient() {
        let dir = temp_dir("block_roundtrip");
        let store = DiskStore::new(&dir).unwrap();
        let block = Block {
            header: BlockHeader {
                version: 1,
                height: 0,
                prev_block_hash: [0; 32],
                merkle_root: compute_block_merkle_root(&[], "alice", 0),
                timestamp: 1_700_000_000,
                difficulty_target: [0xFF; 32],
                nonce: 0,
            },
            reward_recipient: "alice".into(),
            txs: Vec::new(),
        };
        let hash = block.header.structural_digest();

        store.write_block(&hash, &block).unwrap();
        assert_eq!(store.read_block(&hash).unwrap(), block);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn snapshot_replay_rejects_tampered_ledger_state_despite_valid_checksum() {
        let dir = temp_dir("replay_tampered_state");
        let store = DiskStore::new(&dir).unwrap();
        let seed = [0xAA; 32];
        let hasher = MockRandomXHasher;
        let mut engine = ChainEngine::new(seed, 1_000, 125);

        let mut header = BlockHeader {
            version: 1,
            height: 0,
            prev_block_hash: [0; 32],
            merkle_root: compute_block_merkle_root(&[], "miner", 0),
            timestamp: 1_700_000_000,
            difficulty_target: [0xFF; 32],
            nonce: 0,
        };
        while header.verify_pow(&hasher, &seed).is_err() {
            header.nonce = header.nonce.wrapping_add(1);
        }

        let block = Block {
            header,
            reward_recipient: "miner".into(),
            txs: Vec::new(),
        };
        engine.submit_block(block, &hasher, "miner", 0).unwrap();

        // Tamper with the in-memory balance, then save a snapshot with a valid BLAKE3 checksum.
        engine.state.ledger.set_balance("miner", 999_999_999);
        store.save_engine_snapshot(&engine).unwrap();

        let err = store.load_and_verify_engine_snapshot(&hasher).unwrap_err();
        assert!(matches!(err, PersistenceError::SemanticValidation(_)));
        let err = store.load_engine_snapshot().unwrap_err();
        assert!(matches!(err, PersistenceError::SemanticValidation(_)));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn default_snapshot_load_rejects_tampered_valid_outputs() {
        let dir = temp_dir("tampered_outputs");
        let store = DiskStore::new(&dir).unwrap();
        let mut engine = ChainEngine::new([0xAA; 32], 1_000, 125);
        engine.state.valid_outputs.insert(
            [0xAB; 32],
            crate::privacy::PedersenCommitment::commit(7, 11),
        );
        store.save_engine_snapshot(&engine).unwrap();

        assert!(matches!(
            store.load_engine_snapshot(),
            Err(PersistenceError::SemanticValidation(_))
        ));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn snapshot_replay_accepts_post_quarter_state_and_rejects_monetary_tampering() {
        let dir = temp_dir("post_quarter_snapshot");
        let store = DiskStore::new(&dir).unwrap();
        let seed = [0xAC; 32];
        let hasher = SnapshotReplayHasher;
        let mut engine = ChainEngine::new(seed, 1_000, 125);

        for height in 0..=BLOCKS_PER_QUARTER {
            let difficulty_target = if height == 0 {
                [0xFF; 32]
            } else {
                engine.expected_next_difficulty_target().unwrap()
            };
            let header = BlockHeader {
                version: 1,
                height,
                prev_block_hash: engine.tip_hash().unwrap_or([0; 32]),
                merkle_root: compute_block_merkle_root(&[], "miner", 0),
                timestamp: 1_700_000_000 + height * 120,
                difficulty_target,
                nonce: 0,
            };
            engine
                .submit_block(
                    Block {
                        header,
                        reward_recipient: "miner".into(),
                        txs: Vec::new(),
                    },
                    &hasher,
                    "miner",
                    0,
                )
                .unwrap();
        }

        assert_eq!(engine.state.monetary.block_height, BLOCKS_PER_QUARTER + 1);
        store.save_engine_snapshot(&engine).unwrap();
        let restored = store.load_engine_snapshot().unwrap();
        assert_eq!(restored.state.monetary, engine.state.monetary);

        let mut tampered = engine.clone();
        tampered.state.monetary.quarter_start_supply += 1;
        store.save_engine_snapshot(&tampered).unwrap();
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(PersistenceError::SemanticValidation(_))
        ));

        let mut tampered = engine;
        tampered.state.monetary.miner_reward_pool += 1;
        store.save_engine_snapshot(&tampered).unwrap();
        assert!(matches!(
            store.load_engine_snapshot(),
            Err(PersistenceError::SemanticValidation(_))
        ));

        fs::remove_dir_all(dir).unwrap();
    }
}
