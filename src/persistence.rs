use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::chain_engine::{Block, ChainEngine};
use crate::pow_randomx::Hash256;

const SNAPSHOT_FILE: &str = "state_snapshot.bin";
const BLOCKS_DIRECTORY: &str = "blocks";
const FILE_MAGIC: &[u8; 8] = b"SULPERS1";
const BLOCK_SCHEMA_VERSION: u32 = 3;
const SNAPSHOT_SCHEMA_VERSION: u32 = 4;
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

    pub fn load_engine_snapshot(&self) -> Result<ChainEngine, PersistenceError> {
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
        let version = u32::from_le_bytes(frame[8..12].try_into().expect("fixed version size"));
        let payload_len = u64::from_le_bytes(frame[12..20].try_into().expect("fixed length size"));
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
            .expect("fixed checksum size");
        let actual = *blake3::hash(&frame[..checksum_start]).as_bytes();
        if expected != actual {
            return Err(PersistenceError::CorruptedChecksum { expected, actual });
        }
        Ok((version, frame[HEADER_SIZE..checksum_start].to_vec()))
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
                .map_or(false, |name| {
                    name.starts_with('.') && name.ends_with(".tmp")
                })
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
    use crate::pow_randomx::BlockHeader;

    fn temp_dir(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("sul_persist_test_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn snapshot_roundtrip_and_corruption_detection() {
        let dir = temp_dir("roundtrip");
        let store = DiskStore::new(&dir).unwrap();
        let mut engine = ChainEngine::new([0xAA; 32], 1_000, 125);
        let output_pub = [0xAB; 32];
        let commitment = crate::privacy::PedersenCommitment::zero();
        engine.state.valid_outputs.insert(output_pub, commitment);
        store.save_engine_snapshot(&engine).unwrap();
        let updated_output_pub = [0xAC; 32];
        let updated_commitment = crate::privacy::PedersenCommitment::commit(7, 11);
        engine
            .state
            .valid_outputs
            .insert(updated_output_pub, updated_commitment);
        store.save_engine_snapshot(&engine).unwrap();

        let restored = store.load_engine_snapshot().unwrap();
        assert_eq!(restored.genesis_seed, engine.genesis_seed);
        assert_eq!(restored.initial_supply_sul, engine.initial_supply_sul);
        assert_eq!(
            restored.state.valid_outputs.commitment(&output_pub),
            Some(&commitment)
        );
        assert_eq!(
            restored.state.valid_outputs.commitment(&updated_output_pub),
            Some(&updated_commitment)
        );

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
                merkle_root: compute_block_merkle_root(&[], "alice", 250_000),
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
}
