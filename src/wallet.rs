use blake3::Hasher;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::chain_engine::{hybrid_tx_digest, hybrid_tx_nonce, ChainEngine};
use crate::chain_state::HybridTx;
use crate::ledger::account_id_from_secret;
use crate::monetary::MonetaryState;
use crate::params::ATOMIC_UNITS_PER_DNK;
use crate::privacy::{StealthAddress, StealthWalletKeys};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};

pub type KeyBytes32 = [u8; 32];
pub const WALLET_FILE_NAME: &str = "wallet_store.json";
pub const ALIAS_PREFIX: &str = "DNK";
pub const WALLET_STORE_VERSION: u32 = 3;

static WALLET_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes {
    bytes: Vec<u8>,
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

fn derive_encryption_key(passphrase: &[u8], salt: &[u8]) -> Result<SecretBytes, WalletError> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| WalletError::Parse(format!("argon2 params error: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key_bytes = vec![0u8; 32];
    argon2
        .hash_password_into(passphrase, salt, &mut key_bytes)
        .map_err(|e| WalletError::Parse(format!("argon2 kdf error: {e}")))?;

    Ok(SecretBytes::new(key_bytes))
}

fn encrypt_payload(
    passphrase: &[u8],
    salt: &[u8],
    nonce_12: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, WalletError> {
    let key_secret = derive_encryption_key(passphrase, salt)?;
    let key = aes_gcm::Key::<Aes256Gcm>::from_slice(key_secret.as_slice());
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(nonce_12);

    cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| WalletError::Parse(format!("aes-256-gcm encrypt error: {e}")))
}

fn decrypt_payload(
    passphrase: &[u8],
    salt: &[u8],
    nonce_12: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, WalletError> {
    let key_secret = derive_encryption_key(passphrase, salt)?;
    let key = aes_gcm::Key::<Aes256Gcm>::from_slice(key_secret.as_slice());
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(nonce_12);

    cipher.decrypt(nonce, ciphertext).map_err(|_| {
        WalletError::Parse(
            "failed to decrypt wallet store (wrong passphrase or tampered data)".into(),
        )
    })
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

fn generate_salt_and_nonce() -> ([u8; 16], [u8; 12]) {
    let seq = WALLET_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let mut h_salt = Hasher::new();
    h_salt.update(b"DNK_WALLET_KDF_SALT_V1");
    h_salt.update(&std::process::id().to_le_bytes());
    h_salt.update(&seq.to_le_bytes());
    h_salt.update(&now_nanos.to_le_bytes());
    let salt_full = *h_salt.finalize().as_bytes();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_full[..16]);

    let mut h_nonce = Hasher::new();
    h_nonce.update(b"DNK_WALLET_GCM_NONCE_V1");
    h_nonce.update(&salt);
    h_nonce.update(&seq.to_le_bytes());
    h_nonce.update(&now_nanos.to_le_bytes());
    let nonce_full = *h_nonce.finalize().as_bytes();
    let mut nonce_12 = [0u8; 12];
    nonce_12.copy_from_slice(&nonce_full[..12]);

    (salt, nonce_12)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    Io(String),
    InvalidAlias(String),
    UnknownAlias(String),
    Parse(String),
    AddressIndexExhausted,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "wallet I/O error: {msg}"),
            Self::InvalidAlias(msg) => write!(f, "invalid alias: {msg}"),
            Self::UnknownAlias(alias) => write!(f, "unknown alias: {alias}"),
            Self::Parse(msg) => write!(f, "wallet parse error: {msg}"),
            Self::AddressIndexExhausted => write!(f, "wallet address index exhausted"),
        }
    }
}

impl std::error::Error for WalletError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptographicKeyMaterial {
    pub master_seed: KeyBytes32,
    pub scan_priv: KeyBytes32,
    pub spend_priv: KeyBytes32,
    pub scan_pub: KeyBytes32,
    pub spend_pub: KeyBytes32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressKind {
    Standard,
    Stealth,
}

impl AddressKind {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Standard => "dnk1",
            Self::Stealth => "dnks1",
        }
    }

    pub fn is_confidential(self) -> bool {
        matches!(self, Self::Stealth)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedAddress {
    pub kind: AddressKind,
    pub index: u32,
    pub address: String,
    pub payload_digest: KeyBytes32,
}

impl CryptographicKeyMaterial {
    pub fn from_master_seed(master_seed: KeyBytes32) -> Self {
        let scan_priv = domain_hash_32(b"DNK_WALLET_SCAN_PRIV_V1", &master_seed);
        let spend_priv = domain_hash_32(b"DNK_WALLET_SPEND_PRIV_V1", &master_seed);
        let scan_pub = domain_hash_32(b"DNK_WALLET_SCAN_PUB_V1", &scan_priv);
        let spend_pub = domain_hash_32(b"DNK_WALLET_SPEND_PUB_V1", &spend_priv);

        Self {
            master_seed,
            scan_priv,
            spend_priv,
            scan_pub,
            spend_pub,
        }
    }

    pub fn from_seed_material(seed_material: &[u8]) -> Self {
        let master_seed = domain_hash_32(b"DNK_WALLET_MASTER_SEED_V1", seed_material);
        Self::from_master_seed(master_seed);
        let scan_priv = domain_hash_32(b"DNK_WALLET_SCAN_PRIV_V1", &master_seed);
        let spend_priv = domain_hash_32(b"DNK_WALLET_SPEND_PRIV_V1", &master_seed);
        let scan_pub = domain_hash_32(b"DNK_WALLET_SCAN_PUB_V1", &scan_priv);
        let spend_pub = domain_hash_32(b"DNK_WALLET_SPEND_PUB_V1", &spend_priv);

        Self {
            master_seed,
            scan_priv,
            spend_priv,
            scan_pub,
            spend_pub,
        }
    }

    pub fn derive_address(&self, index: u32, kind: AddressKind) -> DerivedAddress {
        let mut hasher = Hasher::new();
        hasher.update(b"DNK_DERIVE_ADDRESS_V1");
        hasher.update(kind.prefix().as_bytes());
        hasher.update(&index.to_le_bytes());
        hasher.update(&self.master_seed);
        hasher.update(&self.scan_pub);
        hasher.update(&self.spend_pub);

        if kind.is_confidential() {
            let mut stealth_input = Vec::with_capacity(64 + 4);
            stealth_input.extend_from_slice(&self.scan_pub);
            stealth_input.extend_from_slice(&self.spend_pub);
            stealth_input.extend_from_slice(&index.to_le_bytes());
            let stealth_scalar = domain_hash_32(b"DNK_STEALTH_BRANCH_V1", &stealth_input);
            hasher.update(&stealth_scalar);
        }

        let digest: KeyBytes32 = *hasher.finalize().as_bytes();
        let address = format!("{}{}", kind.prefix(), bytes_to_lower_hex(&digest));

        DerivedAddress {
            kind,
            index,
            address,
            payload_digest: digest,
        }
    }

    fn indexed_seed(&self, domain: &[u8], index: u32) -> KeyBytes32 {
        let mut hasher = Hasher::new();
        hasher.update(domain);
        hasher.update(&self.master_seed);
        hasher.update(&index.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn transparent_signing_key(&self, index: u32) -> KeyBytes32 {
        let mut counter = 0u64;
        loop {
            let mut hasher = Hasher::new();
            hasher.update(b"DNK_TRANSPARENT_SIGNING_KEY_V2");
            hasher.update(&self.master_seed);
            hasher.update(&index.to_le_bytes());
            hasher.update(&counter.to_le_bytes());
            let mut wide = [0; 64];
            hasher.finalize_xof().fill(&mut wide);
            let scalar = Scalar::from_bytes_mod_order_wide(&wide);
            if scalar != Scalar::ZERO {
                return scalar.to_bytes();
            }
            counter = counter
                .checked_add(1)
                .expect("signing key derivation exhausted");
        }
    }

    pub fn stealth_keys(&self, index: u32) -> StealthWalletKeys {
        StealthWalletKeys::from_seed(&self.indexed_seed(b"DNK_STEALTH_SEED_V2", index))
    }

    pub fn derive_protocol_address(&self, index: u32, kind: AddressKind) -> DerivedAddress {
        let (address, payload_digest) = match kind {
            AddressKind::Standard => {
                let id = account_id_from_secret(&self.transparent_signing_key(index))
                    .expect("derived signing key is valid");
                let mut digest = [0; 32];
                digest.copy_from_slice(&decode_hex_bytes(&id).expect("account ID is hex"));
                (format!("dnk2{id}"), digest)
            }
            AddressKind::Stealth => {
                let public = self.stealth_keys(index).public_address();
                let address = format!(
                    "dnks2{}{}",
                    bytes_to_lower_hex(&public.scan_pub),
                    bytes_to_lower_hex(&public.spend_pub)
                );
                (address, public.spend_pub)
            }
        };
        DerivedAddress {
            kind,
            index,
            address,
            payload_digest,
        }
    }

    pub fn owns_derived_address(
        &self,
        candidate: &str,
        max_index_exclusive: u32,
    ) -> Option<DerivedAddress> {
        for idx in 0..max_index_exclusive {
            for kind in [AddressKind::Standard, AddressKind::Stealth] {
                for derived in [
                    self.derive_address(idx, kind),
                    self.derive_protocol_address(idx, kind),
                ] {
                    if derived.address == candidate {
                        return Some(derived);
                    }
                }
            }
        }
        None
    }
}

pub fn validate_dnk_address_format(addr: &str) -> Result<AddressKind, WalletError> {
    let trimmed = addr.trim();
    let (kind, rest, expected_len) = if let Some(r) = trimmed.strip_prefix("dnks2") {
        (AddressKind::Stealth, r, 128)
    } else if let Some(r) = trimmed.strip_prefix("dnk2") {
        (AddressKind::Standard, r, 64)
    } else if let Some(r) = trimmed.strip_prefix("dnks1") {
        (AddressKind::Stealth, r, 64)
    } else if let Some(r) = trimmed.strip_prefix("dnk1") {
        (AddressKind::Standard, r, 64)
    } else {
        return Err(WalletError::Parse(
            "address must start with 'dnk1', 'dnks1', 'dnk2' or 'dnks2'".into(),
        ));
    };

    if rest.len() != expected_len
        || !rest
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(WalletError::Parse(
            "address payload has invalid length or is not lowercase hexadecimal".into(),
        ));
    }

    if trimmed.starts_with("dnk2") || trimmed.starts_with("dnks2") {
        let bytes = decode_hex_bytes(rest)?;
        for chunk in bytes.chunks(32) {
            let mut point = [0; 32];
            point.copy_from_slice(chunk);
            let point = CompressedRistretto(point)
                .decompress()
                .ok_or_else(|| WalletError::Parse("invalid address public key".into()))?;
            if point == Default::default() {
                return Err(WalletError::Parse("identity address public key".into()));
            }
        }
    }
    Ok(kind)
}

pub fn transparent_account_id(address: &str) -> Result<&str, WalletError> {
    if validate_dnk_address_format(address)? != AddressKind::Standard {
        return Err(WalletError::Parse("expected transparent address".into()));
    }
    address
        .strip_prefix("dnk2")
        .ok_or_else(|| WalletError::Parse("legacy address has no signing key".into()))
}

pub fn parse_stealth_address(address: &str) -> Result<StealthAddress, WalletError> {
    if validate_dnk_address_format(address)? != AddressKind::Stealth {
        return Err(WalletError::Parse("expected stealth address".into()));
    }
    let payload = address
        .strip_prefix("dnks2")
        .ok_or_else(|| WalletError::Parse("legacy stealth address has no public keys".into()))?;
    let bytes = decode_hex_bytes(payload)?;
    let mut scan_pub = [0; 32];
    let mut spend_pub = [0; 32];
    scan_pub.copy_from_slice(&bytes[..32]);
    spend_pub.copy_from_slice(&bytes[32..]);
    Ok(StealthAddress {
        scan_pub,
        spend_pub,
    })
}

fn domain_hash_32(domain: &[u8], data: &[u8]) -> KeyBytes32 {
    let mut hasher = Hasher::new();
    hasher.update(domain);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_bytes(hex_str: &str) -> Result<Vec<u8>, WalletError> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if !trimmed.len().is_multiple_of(2) || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(WalletError::Parse(
            "invalid hex-encoded field in wallet store".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
    for i in (0..trimmed.len()).step_by(2) {
        let byte = u8::from_str_radix(&trimmed[i..i + 2], 16)
            .map_err(|e| WalletError::Parse(e.to_string()))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveAddress {
    pub index: u32,
    pub address: String,
    pub label: Option<String>,
    pub confidential_stealth: bool,
    pub derivation_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletAccount {
    pub alias: String,
    pub primary_address: String,
    pub receive_addresses: Vec<ReceiveAddress>,
    pub next_index: u32,
    pub key_material: CryptographicKeyMaterial,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalletStore {
    pub accounts: Vec<WalletAccount>,
    pub alias_directory: HashMap<String, String>,
}

pub fn compute_check_digit(payload_hex6: &str) -> Result<char, WalletError> {
    if payload_hex6.len() != 6 || !payload_hex6.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(WalletError::InvalidAlias(
            "payload must be 6 hexadecimal characters".into(),
        ));
    }
    let mut sum: u32 = 0;
    for (idx, ch) in payload_hex6.to_ascii_uppercase().chars().enumerate() {
        let val = ch.to_digit(16).unwrap_or(0);
        let weight = ((idx % 3) + 1) as u32;
        sum = sum.saturating_add(val.saturating_mul(weight));
    }
    let digit = (sum % 10) as u8;
    Ok((b'0' + digit) as char)
}

pub fn format_alias(payload_hex6: &str) -> Result<String, WalletError> {
    let normalized = payload_hex6.trim().to_ascii_uppercase();
    let check = compute_check_digit(&normalized)?;
    Ok(format!("{ALIAS_PREFIX}-{normalized}-{check}"))
}

pub fn validate_alias(alias: &str) -> Result<String, WalletError> {
    let normalized = alias.trim().to_ascii_uppercase();
    let parts: Vec<&str> = normalized.split('-').collect();
    if parts.len() != 3 || parts[0] != ALIAS_PREFIX {
        return Err(WalletError::InvalidAlias(
            "expected format DNK-XXXXXX-D".into(),
        ));
    }
    let payload = parts[1];
    let check_part = parts[2];
    if check_part.len() != 1 || !check_part.chars().all(|c| c.is_ascii_digit()) {
        return Err(WalletError::InvalidAlias(
            "check digit must be a single numeric digit".into(),
        ));
    }
    let expected = compute_check_digit(payload)?;
    let actual = check_part.chars().next().unwrap();
    if actual != expected {
        return Err(WalletError::InvalidAlias(format!(
            "check digit mismatch for {normalized}: expected {expected}, got {actual}"
        )));
    }
    Ok(normalized)
}

fn encode_label_field(label: Option<&str>) -> String {
    match label {
        None => String::new(),
        Some(text) => bytes_to_lower_hex(text.as_bytes()),
    }
}

fn decode_label_field(hex_str: &str) -> Result<Option<String>, WalletError> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let text = String::from_utf8(bytes).map_err(|e| WalletError::Parse(e.to_string()))?;
    Ok(Some(text))
}

fn cleanup_stale_temp_files(dir: &Path) -> Result<(), WalletError> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| WalletError::Io(e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| WalletError::Io(e.to_string()))?;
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

fn write_atomic_file(path: &Path, content: &str) -> Result<(), WalletError> {
    let parent = path
        .parent()
        .ok_or_else(|| WalletError::Io("missing parent directory for wallet file".into()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| WalletError::Io("invalid wallet file name".into()))?;

    let (temp_path, mut file) = loop {
        let seq = WALLET_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (candidate, f),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(WalletError::Io(err.to_string())),
        }
    };

    let write_res = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(WalletError::Io(err.to_string()));
    }

    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(WalletError::Io(err.to_string()));
    }

    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

impl WalletStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_account(
        &mut self,
        payload_hex6: &str,
        seed_tag: &str,
    ) -> Result<&mut WalletAccount, WalletError> {
        let alias = format_alias(payload_hex6)?;
        let key_material = CryptographicKeyMaterial::from_seed_material(seed_tag.as_bytes());
        let primary_address = key_material
            .derive_protocol_address(0, AddressKind::Standard)
            .address;
        let initial_recv = ReceiveAddress {
            index: 0,
            address: primary_address.clone(),
            label: Some("Principal".into()),
            confidential_stealth: false,
            derivation_version: 2,
        };
        self.alias_directory
            .insert(alias.clone(), primary_address.clone());

        let account = WalletAccount {
            alias,
            primary_address,
            receive_addresses: vec![initial_recv],
            next_index: 1,
            key_material,
        };
        self.accounts.push(account);
        Ok(self.accounts.last_mut().expect("just pushed account"))
    }

    pub fn derive_receive_address(
        &mut self,
        alias: &str,
        _seed_tag: &str,
        confidential_stealth: bool,
        label: Option<String>,
    ) -> Result<ReceiveAddress, WalletError> {
        let valid_alias = validate_alias(alias)?;
        let acc = self
            .accounts
            .iter_mut()
            .find(|a| a.alias == valid_alias)
            .ok_or_else(|| WalletError::UnknownAlias(valid_alias.clone()))?;

        let idx = acc.next_index;
        acc.next_index = acc
            .next_index
            .checked_add(1)
            .ok_or(WalletError::AddressIndexExhausted)?;
        let kind = if confidential_stealth {
            AddressKind::Stealth
        } else {
            AddressKind::Standard
        };
        let addr = acc.key_material.derive_protocol_address(idx, kind).address;
        let entry = ReceiveAddress {
            index: idx,
            address: addr,
            label,
            confidential_stealth,
            derivation_version: 2,
        };
        acc.receive_addresses.push(entry.clone());
        Ok(entry)
    }

    pub fn resolve_recipient(&self, input: &str) -> Result<String, WalletError> {
        let trimmed = input.trim();
        if trimmed.to_ascii_uppercase().starts_with("DNK-") {
            let valid_alias = validate_alias(trimmed)?;
            self.alias_directory
                .get(&valid_alias)
                .cloned()
                .ok_or(WalletError::UnknownAlias(valid_alias))
        } else {
            validate_dnk_address_format(trimmed)?;
            Ok(trimmed.to_string())
        }
    }

    pub fn all_addresses_for_alias(&self, alias: &str) -> Result<Vec<String>, WalletError> {
        let valid_alias = validate_alias(alias)?;
        let acc = self
            .accounts
            .iter()
            .find(|a| a.alias == valid_alias)
            .ok_or(WalletError::UnknownAlias(valid_alias))?;
        Ok(acc
            .receive_addresses
            .iter()
            .map(|r| r.address.clone())
            .collect())
    }

    pub fn save_to_dir(&self, dir: &Path) -> Result<PathBuf, WalletError> {
        fs::create_dir_all(dir).map_err(|e| WalletError::Io(e.to_string()))?;
        cleanup_stale_temp_files(dir)?;
        let path = dir.join(WALLET_FILE_NAME);

        let mut serialized = String::new();
        serialized.push_str(&format!("version={WALLET_STORE_VERSION}\n"));
        for acc in &self.accounts {
            serialized.push_str(&format!(
                "account|{}|{}|{}|{}\n",
                acc.alias,
                acc.primary_address,
                acc.next_index,
                bytes_to_lower_hex(&acc.key_material.master_seed)
            ));
            for recv in &acc.receive_addresses {
                serialized.push_str(&format!(
                    "recv|{}|{}|{}|{}|{}|{}\n",
                    acc.alias,
                    recv.index,
                    recv.confidential_stealth,
                    recv.address,
                    encode_label_field(recv.label.as_deref()),
                    recv.derivation_version
                ));
            }
        }
        for (alias, addr) in &self.alias_directory {
            serialized.push_str(&format!("dir|{}|{}\n", alias, addr));
        }

        write_atomic_file(&path, &serialized)?;
        Ok(path)
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self, WalletError> {
        cleanup_stale_temp_files(dir)?;
        let path = dir.join(WALLET_FILE_NAME);
        let content = fs::read_to_string(&path).map_err(|e| WalletError::Io(e.to_string()))?;
        let mut store = WalletStore::new();
        let mut acc_index_by_alias: HashMap<String, usize> = HashMap::new();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(ver_str) = trimmed.strip_prefix("version=") {
                let file_version = ver_str
                    .parse::<u32>()
                    .map_err(|e| WalletError::Parse(e.to_string()))?;
                if file_version == 0 || file_version > WALLET_STORE_VERSION {
                    return Err(WalletError::Parse(format!(
                        "unsupported wallet store version: {file_version}"
                    )));
                }
                continue;
            }

            let parts: Vec<&str> = trimmed.split('|').collect();
            match parts.as_slice() {
                ["account", alias, primary, next_idx] => {
                    let next_index = next_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let fallback_seed = format!("{alias}:{primary}");
                    let key_material =
                        CryptographicKeyMaterial::from_seed_material(fallback_seed.as_bytes());
                    let idx = store.accounts.len();
                    store.accounts.push(WalletAccount {
                        alias: (*alias).to_string(),
                        primary_address: (*primary).to_string(),
                        receive_addresses: Vec::new(),
                        next_index,
                        key_material,
                    });
                    acc_index_by_alias.insert((*alias).to_string(), idx);
                }
                ["account", alias, primary, next_idx, seed_hex] => {
                    let next_index = next_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let seed_bytes = decode_hex_bytes(seed_hex)?;
                    let key_material = if seed_bytes.len() == 32 {
                        let mut ms = [0u8; 32];
                        ms.copy_from_slice(&seed_bytes);
                        CryptographicKeyMaterial::from_master_seed(ms)
                    } else {
                        CryptographicKeyMaterial::from_seed_material(&seed_bytes)
                    };
                    let idx = store.accounts.len();
                    store.accounts.push(WalletAccount {
                        alias: (*alias).to_string(),
                        primary_address: (*primary).to_string(),
                        receive_addresses: Vec::new(),
                        next_index,
                        key_material,
                    });
                    acc_index_by_alias.insert((*alias).to_string(), idx);
                }
                ["recv", alias, r_idx, stealth_str, addr] => {
                    let index = r_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let confidential_stealth = stealth_str
                        .parse::<bool>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    if let Some(&a_idx) = acc_index_by_alias.get(*alias) {
                        store.accounts[a_idx]
                            .receive_addresses
                            .push(ReceiveAddress {
                                index,
                                address: (*addr).to_string(),
                                label: None,
                                confidential_stealth,
                                derivation_version: 1,
                            });
                    }
                }
                ["recv", alias, r_idx, stealth_str, addr, label_hex] => {
                    let index = r_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let confidential_stealth = stealth_str
                        .parse::<bool>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let label = decode_label_field(label_hex)?;
                    if let Some(&a_idx) = acc_index_by_alias.get(*alias) {
                        store.accounts[a_idx]
                            .receive_addresses
                            .push(ReceiveAddress {
                                index,
                                address: (*addr).to_string(),
                                label,
                                confidential_stealth,
                                derivation_version: 1,
                            });
                    }
                }
                ["recv", alias, r_idx, stealth_str, addr, label_hex, version] => {
                    let index = r_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let confidential_stealth = stealth_str
                        .parse::<bool>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let derivation_version = version
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    if derivation_version != 1 && derivation_version != 2 {
                        return Err(WalletError::Parse(format!(
                            "unsupported address derivation version: {derivation_version}"
                        )));
                    }
                    let label = decode_label_field(label_hex)?;
                    if let Some(&a_idx) = acc_index_by_alias.get(*alias) {
                        store.accounts[a_idx]
                            .receive_addresses
                            .push(ReceiveAddress {
                                index,
                                address: (*addr).to_string(),
                                label,
                                confidential_stealth,
                                derivation_version,
                            });
                    }
                }
                ["dir", alias, addr] => {
                    store
                        .alias_directory
                        .insert((*alias).to_string(), (*addr).to_string());
                }
                _ => {
                    return Err(WalletError::Parse(format!(
                        "unrecognized wallet record: {trimmed}"
                    )));
                }
            }
        }
        Ok(store)
    }
    pub fn save_encrypted_to_dir(
        &self,
        dir: &Path,
        passphrase: &str,
    ) -> Result<PathBuf, WalletError> {
        if passphrase.is_empty() {
            return Err(WalletError::Parse(
                "wallet passphrase cannot be empty".into(),
            ));
        }
        fs::create_dir_all(dir).map_err(|e| WalletError::Io(e.to_string()))?;
        cleanup_stale_temp_files(dir)?;
        let path = dir.join(WALLET_FILE_NAME);

        let serialized = self.serialize_plain_lines();
        let (salt, nonce_12) = generate_salt_and_nonce();
        let ciphertext = encrypt_payload(
            passphrase.as_bytes(),
            &salt,
            &nonce_12,
            serialized.as_bytes(),
        )?;

        let framed = format!(
            "encrypted_v1|{}|{}|{}\n",
            bytes_to_lower_hex(&salt),
            bytes_to_lower_hex(&nonce_12),
            bytes_to_lower_hex(&ciphertext),
        );
        write_atomic_file(&path, &framed)?;
        Ok(path)
    }

    pub fn load_encrypted_from_dir(dir: &Path, passphrase: &str) -> Result<Self, WalletError> {
        if passphrase.is_empty() {
            return Err(WalletError::Parse(
                "wallet passphrase cannot be empty".into(),
            ));
        }
        cleanup_stale_temp_files(dir)?;
        let path = dir.join(WALLET_FILE_NAME);
        let content = fs::read_to_string(&path).map_err(|e| WalletError::Io(e.to_string()))?;
        let first_line = content
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or_else(|| WalletError::Parse("empty wallet file".into()))?;

        let Some(rest) = first_line.strip_prefix("encrypted_v1|") else {
            return Err(WalletError::Parse(
                "wallet file is not in encrypted_v1 format".into(),
            ));
        };
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 3 {
            return Err(WalletError::Parse("malformed encrypted_v1 header".into()));
        }

        let salt = decode_hex_bytes(parts[0])?;
        let nonce_vec = decode_hex_bytes(parts[1])?;
        let ciphertext = decode_hex_bytes(parts[2])?;
        if nonce_vec.len() != 12 {
            return Err(WalletError::Parse(
                "invalid nonce length for AES-256-GCM".into(),
            ));
        }
        let mut nonce_12 = [0u8; 12];
        nonce_12.copy_from_slice(&nonce_vec);

        let plain_bytes = decrypt_payload(passphrase.as_bytes(), &salt, &nonce_12, &ciphertext)?;
        let plain_secret = SecretBytes::new(plain_bytes);
        let plain_str = std::str::from_utf8(plain_secret.as_slice())
            .map_err(|e| WalletError::Parse(e.to_string()))?;

        Self::parse_plain_lines(plain_str)
    }
    fn serialize_plain_lines(&self) -> String {
        let mut serialized = String::new();
        serialized.push_str(&format!("version={WALLET_STORE_VERSION}\n"));
        for acc in &self.accounts {
            serialized.push_str(&format!(
                "account|{}|{}|{}|{}\n",
                acc.alias,
                acc.primary_address,
                acc.next_index,
                bytes_to_lower_hex(&acc.key_material.master_seed)
            ));
            for recv in &acc.receive_addresses {
                serialized.push_str(&format!(
                    "recv|{}|{}|{}|{}|{}\n",
                    acc.alias,
                    recv.index,
                    recv.confidential_stealth,
                    recv.address,
                    encode_label_field(recv.label.as_deref())
                ));
            }
        }
        for (alias, addr) in &self.alias_directory {
            serialized.push_str(&format!("dir|{}|{}\n", alias, addr));
        }
        serialized
    }

    fn parse_plain_lines(content: &str) -> Result<Self, WalletError> {
        let mut store = WalletStore::new();
        let mut acc_index_by_alias: HashMap<String, usize> = HashMap::new();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(ver_str) = trimmed.strip_prefix("version=") {
                let file_version = ver_str
                    .parse::<u32>()
                    .map_err(|e| WalletError::Parse(e.to_string()))?;
                if file_version == 0 || file_version > WALLET_STORE_VERSION {
                    return Err(WalletError::Parse(format!(
                        "unsupported wallet store version: {file_version}"
                    )));
                }
                continue;
            }

            let parts: Vec<&str> = trimmed.split('|').collect();
            match parts.as_slice() {
                ["account", alias, primary, next_idx] => {
                    let next_index = next_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let fallback_seed = format!("{alias}:{primary}");
                    let key_material =
                        CryptographicKeyMaterial::from_seed_material(fallback_seed.as_bytes());
                    let idx = store.accounts.len();
                    store.accounts.push(WalletAccount {
                        alias: (*alias).to_string(),
                        primary_address: (*primary).to_string(),
                        receive_addresses: Vec::new(),
                        next_index,
                        key_material,
                    });
                    acc_index_by_alias.insert((*alias).to_string(), idx);
                }
                ["account", alias, primary, next_idx, seed_hex] => {
                    let next_index = next_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let seed_bytes = decode_hex_bytes(seed_hex)?;
                    let key_material = CryptographicKeyMaterial::from_seed_material(&seed_bytes);
                    let idx = store.accounts.len();
                    store.accounts.push(WalletAccount {
                        alias: (*alias).to_string(),
                        primary_address: (*primary).to_string(),
                        receive_addresses: Vec::new(),
                        next_index,
                        key_material,
                    });
                    acc_index_by_alias.insert((*alias).to_string(), idx);
                }
                ["recv", alias, r_idx, stealth_str, addr] => {
                    let index = r_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let confidential_stealth = stealth_str
                        .parse::<bool>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    if let Some(&a_idx) = acc_index_by_alias.get(*alias) {
                        store.accounts[a_idx]
                            .receive_addresses
                            .push(ReceiveAddress {
                                index,
                                address: (*addr).to_string(),
                                label: None,
                                confidential_stealth,
                                derivation_version: 1,
                            });
                    }
                }
                ["recv", alias, r_idx, stealth_str, addr, label_hex] => {
                    let index = r_idx
                        .parse::<u32>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let confidential_stealth = stealth_str
                        .parse::<bool>()
                        .map_err(|e| WalletError::Parse(e.to_string()))?;
                    let label = decode_label_field(label_hex)?;
                    if let Some(&a_idx) = acc_index_by_alias.get(*alias) {
                        store.accounts[a_idx]
                            .receive_addresses
                            .push(ReceiveAddress {
                                index,
                                address: (*addr).to_string(),
                                label,
                                confidential_stealth,
                                derivation_version: 1,
                            });
                    }
                }
                ["dir", alias, addr] => {
                    store
                        .alias_directory
                        .insert((*alias).to_string(), (*addr).to_string());
                }
                _ => {
                    return Err(WalletError::Parse(format!(
                        "unrecognized wallet record: {trimmed}"
                    )));
                }
            }
        }
        Ok(store)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryAmount {
    KnownAtomic { atomic: u128, positive: bool },
    ConfidentialHidden,
    UnrecordedInBlock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletHistoryEntry {
    pub block_height: u64,
    pub tx_digest: [u8; 32],
    pub kind_label: String,
    pub amount: HistoryAmount,
    pub alias: String,
    pub address: String,
}

pub fn format_history_amount(amount: &HistoryAmount) -> String {
    match amount {
        HistoryAmount::KnownAtomic { atomic, positive } => {
            let sign = if *positive { "+" } else { "-" };
            format!(
                "{sign}{}.{:08}",
                atomic / ATOMIC_UNITS_PER_DNK,
                atomic % ATOMIC_UNITS_PER_DNK
            )
        }
        HistoryAmount::ConfidentialHidden => "Confidencial".to_string(),
        HistoryAmount::UnrecordedInBlock => "Ver saldo/estado".to_string(),
    }
}

struct WalletScanContext {
    addresses: HashSet<String>,
    stealth_keys: Vec<StealthWalletKeys>,
}

impl WalletScanContext {
    fn new(account: &WalletAccount) -> Result<Self, WalletError> {
        let mut addresses = HashSet::new();
        let mut stealth_keys = vec![StealthWalletKeys::from_seed(
            &account.key_material.master_seed,
        )];
        for entry in &account.receive_addresses {
            if entry.derivation_version == 1 {
                addresses.insert(entry.address.clone());
            } else if entry.derivation_version == 2 {
                let kind = if entry.confidential_stealth {
                    AddressKind::Stealth
                } else {
                    AddressKind::Standard
                };
                if account
                    .key_material
                    .derive_protocol_address(entry.index, kind)
                    .address
                    != entry.address
                {
                    return Err(WalletError::Parse(
                        "derived address does not match wallet seed".into(),
                    ));
                }
                if entry.confidential_stealth {
                    stealth_keys.push(account.key_material.stealth_keys(entry.index));
                } else {
                    addresses.insert(entry.address.clone());
                    addresses.insert(transparent_account_id(&entry.address)?.to_string());
                }
            } else {
                return Err(WalletError::Parse(
                    "unsupported address derivation version".into(),
                ));
            }
        }
        Ok(Self {
            addresses,
            stealth_keys,
        })
    }

    fn owns_transparent(&self, address: &str) -> bool {
        self.addresses.contains(address)
    }

    fn scans_output(&self, output: &crate::privacy::StealthOutput) -> bool {
        self.stealth_keys
            .iter()
            .any(|keys| keys.scan_output(output).is_some())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxPrivacyMode {
    Transparent,
    Confidential,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAmountView {
    KnownAtomic { atomic: u128, positive: bool },
    InternalTransfer { atomic: u128 },
    ConfidentialHidden,
    UnrelatedToWallet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTxSummary {
    pub tx_digest: [u8; 32],
    pub nonce: u64,
    pub mode: TxPrivacyMode,
    pub discount_atomic: Option<u128>,
    pub amount_view: PendingAmountView,
    /// Confidential transactions only indicate recognized outputs, not outgoing spends.
    pub touches_wallet: bool,
}

pub fn format_atomic_dnk(atomic: u128) -> String {
    format!(
        "{}.{:08} DNK",
        atomic / ATOMIC_UNITS_PER_DNK,
        atomic % ATOMIC_UNITS_PER_DNK
    )
}

pub fn scan_pending_mempool_for_alias(
    store: &WalletStore,
    engine: &ChainEngine,
    alias: &str,
    reference_occupancy_ppm: Option<u128>,
) -> Result<Vec<PendingTxSummary>, WalletError> {
    scan_pending_transactions_for_alias(
        store,
        engine.mempool.pending_txs(),
        alias,
        reference_occupancy_ppm,
    )
}

pub fn scan_pending_transactions_for_alias<'a>(
    store: &WalletStore,
    transactions: impl IntoIterator<Item = &'a HybridTx>,
    alias: &str,
    reference_occupancy_ppm: Option<u128>,
) -> Result<Vec<PendingTxSummary>, WalletError> {
    let alias = validate_alias(alias)?;
    let account = store
        .accounts
        .iter()
        .find(|account| account.alias == alias)
        .ok_or(WalletError::UnknownAlias(alias))?;
    let scan = WalletScanContext::new(account)?;

    Ok(transactions
        .into_iter()
        .map(|htx| {
            let (mode, discount_atomic, amount_view, touches_wallet) = match htx {
                HybridTx::Transparent { tx, .. } => {
                    let from_owned = scan.owns_transparent(&tx.from);
                    let to_owned = scan.owns_transparent(&tx.to);
                    let amount_view = match (from_owned, to_owned) {
                        (true, true) => PendingAmountView::InternalTransfer {
                            atomic: tx.amount_atomic,
                        },
                        (true, false) | (false, true) => PendingAmountView::KnownAtomic {
                            atomic: tx.amount_atomic,
                            positive: to_owned,
                        },
                        (false, false) => PendingAmountView::UnrelatedToWallet,
                    };
                    (
                        TxPrivacyMode::Transparent,
                        reference_occupancy_ppm.map(|occupancy| {
                            MonetaryState::calculate_tx_discount(tx.amount_atomic, occupancy)
                        }),
                        amount_view,
                        from_owned || to_owned,
                    )
                }
                HybridTx::Confidential { tx, .. } => {
                    let found = tx.outputs.iter().any(|output| scan.scans_output(output));
                    (
                        TxPrivacyMode::Confidential,
                        Some(tx.discount_atomic),
                        if found {
                            PendingAmountView::ConfidentialHidden
                        } else {
                            PendingAmountView::UnrelatedToWallet
                        },
                        found,
                    )
                }
            };
            PendingTxSummary {
                tx_digest: hybrid_tx_digest(htx),
                nonce: hybrid_tx_nonce(htx),
                mode,
                discount_atomic,
                amount_view,
                touches_wallet,
            }
        })
        .collect())
}

pub fn scan_wallet_history_for_alias(
    store: &WalletStore,
    engine: &ChainEngine,
    alias: &str,
) -> Result<Vec<WalletHistoryEntry>, WalletError> {
    let valid_alias = validate_alias(alias)?;
    let account = store
        .accounts
        .iter()
        .find(|a| a.alias == valid_alias)
        .ok_or_else(|| WalletError::UnknownAlias(valid_alias.clone()))?;

    let scan = WalletScanContext::new(account)?;
    let is_owned = |addr: &str| scan.owns_transparent(addr);

    let mut entries = Vec::new();

    for block_hash in engine.canonical_hashes() {
        let Some(info) = engine.stored_block_info(block_hash) else {
            continue;
        };
        let height = info.block.header.height;

        if is_owned(&info.block.reward_recipient) {
            entries.push(WalletHistoryEntry {
                block_height: height,
                tx_digest: *block_hash,
                kind_label: "Mineracao".to_string(),
                amount: HistoryAmount::UnrecordedInBlock,
                alias: valid_alias.clone(),
                address: info.block.reward_recipient.clone(),
            });
        }

        for htx in &info.block.txs {
            let digest = hybrid_tx_digest(htx);
            match htx {
                HybridTx::Transparent { tx, .. } => {
                    if is_owned(&tx.to) {
                        entries.push(WalletHistoryEntry {
                            block_height: height,
                            tx_digest: digest,
                            kind_label: "Recebido".to_string(),
                            amount: HistoryAmount::KnownAtomic {
                                atomic: tx.amount_atomic,
                                positive: true,
                            },
                            alias: valid_alias.clone(),
                            address: tx.to.clone(),
                        });
                    }
                    if is_owned(&tx.from) {
                        entries.push(WalletHistoryEntry {
                            block_height: height,
                            tx_digest: digest,
                            kind_label: "Enviado".to_string(),
                            amount: HistoryAmount::KnownAtomic {
                                atomic: tx.amount_atomic,
                                positive: false,
                            },
                            alias: valid_alias.clone(),
                            address: tx.from.clone(),
                        });
                    }
                }
                HybridTx::Confidential { tx, .. } => {
                    for output in &tx.outputs {
                        if scan.scans_output(output) {
                            entries.push(WalletHistoryEntry {
                                block_height: height,
                                tx_digest: digest,
                                kind_label: "Recebido (Stealth)".to_string(),
                                amount: HistoryAmount::ConfidentialHidden,
                                alias: valid_alias.clone(),
                                address: account.primary_address.clone(),
                            });
                            break;
                        }
                    }
                }
            }
        }
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::antispam::{solve_micro_pow, AntiSpamChallenge};
    use crate::ledger::{test_signing_key, TransferTx};
    use crate::params::MAX_TX_DISCOUNT_ATOMIC;
    use crate::privacy::{
        build_confidential_tx, compute_key_image, verify_confidential_tx, KeyImageSet,
        PedersenCommitment, RingCtInput, MIN_RING_SIZE,
    };
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;

    fn pending_transparent(key: &[u8; 32], to: String, amount: u128) -> HybridTx {
        let tx = TransferTx::signed(key, &[1; 32], to, amount).unwrap();
        let challenge = AntiSpamChallenge {
            prev_block_hash: [0; 32],
            tx_digest: tx.digest(),
            amount_atomic: amount,
            occupancy_ppm: 500_000,
        };
        let nonce = solve_micro_pow(&challenge);
        HybridTx::Transparent {
            tx,
            challenge,
            nonce,
        }
    }

    fn pending_confidential(address: StealthAddress, tag: u64) -> HybridTx {
        let amount = 100_000_000;
        let secret = Scalar::from(42u64 + tag);
        let signer_index = 3;
        let mut ring: Vec<[u8; 32]> = (0..MIN_RING_SIZE)
            .map(|index| {
                (Scalar::from(index as u64 + 100) * RISTRETTO_BASEPOINT_POINT)
                    .compress()
                    .to_bytes()
            })
            .collect();
        ring[signer_index] = (secret * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
        let key_image = compute_key_image(&secret.to_bytes(), &ring[signer_index]).unwrap();
        let commitment = PedersenCommitment::commit(amount + MAX_TX_DISCOUNT_ATOMIC, 3);
        let mut ring_commitments = vec![PedersenCommitment::zero(); ring.len()];
        ring_commitments[signer_index] = commitment;
        let input = RingCtInput {
            ring_members: ring,
            ring_commitments,
            pseudo_commitment: commitment,
            key_image,
        };
        let tx = build_confidential_tx(
            vec![input],
            &[3],
            &[0],
            &[(address, amount, [7; 32], 0)],
            &[signer_index],
            &[secret.to_bytes()],
            &[[8; 32]],
            MAX_TX_DISCOUNT_ATOMIC,
        )
        .unwrap();
        verify_confidential_tx(&tx, &KeyImageSet::new(), 0).unwrap();
        let challenge = AntiSpamChallenge {
            prev_block_hash: [0; 32],
            tx_digest: tx.digest(),
            amount_atomic: tx.discount_atomic,
            occupancy_ppm: 500_000,
        };
        let nonce = solve_micro_pow(&challenge);
        HybridTx::Confidential {
            tx,
            challenge,
            nonce,
        }
    }

    #[test]
    fn pending_scan_distinguishes_directions_and_estimates_without_changing_balance() {
        let mut store = WalletStore::new();
        let account = store.create_account("7F3A92", "pending-seed").unwrap();
        let alias = account.alias.clone();
        let key = account.key_material.transparent_signing_key(0);
        let owned_id = transparent_account_id(&account.primary_address)
            .unwrap()
            .to_string();
        let second = store
            .derive_receive_address(&alias, "", false, None)
            .unwrap();
        let second_key = store.accounts[0]
            .key_material
            .transparent_signing_key(second.index);
        let external_key = test_signing_key(1);
        let external_id = account_id_from_secret(&external_key).unwrap();
        let mut engine = ChainEngine::new([1; 32], 1_000, 125);
        engine.state.ledger.set_balance(owned_id.clone(), 42);
        for tx in [
            pending_transparent(&external_key, owned_id.clone(), 10),
            pending_transparent(&key, external_id.clone(), 20_000_000),
            pending_transparent(&second_key, owned_id.clone(), 30),
            pending_transparent(&external_key, external_id, 40),
        ] {
            engine
                .mempool
                .insert_tx(tx, &engine.genesis_seed, &[])
                .unwrap();
        }
        let summaries = scan_pending_mempool_for_alias(&store, &engine, &alias, None).unwrap();
        assert_eq!(summaries.len(), 4);
        assert_eq!(
            summaries[0].amount_view,
            PendingAmountView::KnownAtomic {
                atomic: 10,
                positive: true
            }
        );
        assert_eq!(
            summaries[1].amount_view,
            PendingAmountView::KnownAtomic {
                atomic: 20_000_000,
                positive: false
            }
        );
        assert_eq!(
            summaries[2].amount_view,
            PendingAmountView::InternalTransfer { atomic: 30 }
        );
        assert_eq!(
            summaries[3].amount_view,
            PendingAmountView::UnrelatedToWallet
        );
        assert!(!summaries[3].touches_wallet);
        assert!(summaries
            .iter()
            .all(|summary| summary.discount_atomic.is_none()));
        for (summary, tx) in summaries.iter().zip(engine.mempool.pending_txs()) {
            assert_eq!(summary.tx_digest, hybrid_tx_digest(tx));
            assert_eq!(summary.nonce, hybrid_tx_nonce(tx));
        }
        let estimated =
            scan_pending_mempool_for_alias(&store, &engine, &alias, Some(1_000_000)).unwrap();
        assert_eq!(
            estimated[1].discount_atomic,
            Some(MonetaryState::calculate_tx_discount(20_000_000, 1_000_000))
        );
        let low = scan_pending_mempool_for_alias(&store, &engine, &alias, Some(0)).unwrap();
        assert_eq!(
            low[1].discount_atomic,
            Some(MonetaryState::calculate_tx_discount(20_000_000, 0))
        );
        assert_ne!(low[1].discount_atomic, estimated[1].discount_atomic);
        assert_eq!(engine.state.ledger.balance_of(&owned_id), 42);
        assert!(scan_pending_mempool_for_alias(&store, &engine, "bad", None).is_err());
        assert!(matches!(
            scan_pending_mempool_for_alias(&store, &engine, &format_alias("123456").unwrap(), None),
            Err(WalletError::UnknownAlias(_))
        ));
        assert_eq!(format_atomic_dnk(123_456_789), "1.23456789 DNK");
    }

    #[test]
    fn pending_scan_recognizes_stealth_outputs_but_never_exposes_amount() {
        let mut store = WalletStore::new();
        let account = store.create_account("7F3A92", "pending-stealth").unwrap();
        let alias = account.alias.clone();
        let legacy =
            StealthWalletKeys::from_seed(&account.key_material.master_seed).public_address();
        let new_address = store
            .derive_receive_address(&alias, "", true, None)
            .unwrap();
        let new_stealth = parse_stealth_address(&new_address.address).unwrap();
        let other = StealthWalletKeys::from_seed(&[99; 32]).public_address();
        let mut engine = ChainEngine::new([1; 32], 1_000, 125);
        for (index, address) in [legacy, new_stealth, other].into_iter().enumerate() {
            engine
                .mempool
                .insert_tx(
                    pending_confidential(address, index as u64),
                    &engine.genesis_seed,
                    &[],
                )
                .unwrap();
        }
        let summaries = scan_pending_mempool_for_alias(&store, &engine, &alias, None).unwrap();
        assert_eq!(summaries.len(), 3);
        for summary in &summaries[..2] {
            assert_eq!(summary.mode, TxPrivacyMode::Confidential);
            assert_eq!(summary.amount_view, PendingAmountView::ConfidentialHidden);
            assert_eq!(summary.discount_atomic, Some(MAX_TX_DISCOUNT_ATOMIC));
            assert!(summary.touches_wallet);
        }
        assert_eq!(
            summaries[2].amount_view,
            PendingAmountView::UnrelatedToWallet
        );
        assert!(!summaries[2].touches_wallet);
    }

    #[test]
    fn alias_check_digit_detects_typos() {
        let valid = format_alias("7F3A92").unwrap();
        assert_eq!(validate_alias(&valid).unwrap(), valid);

        let mut bad: Vec<char> = valid.chars().collect();
        let last = bad.last_mut().unwrap();
        *last = if *last == '0' { '1' } else { '0' };
        let bad_str: String = bad.into_iter().collect();
        assert!(validate_alias(&bad_str).is_err());
    }

    #[test]
    fn derives_multiple_receive_addresses_under_same_alias() {
        let mut store = WalletStore::new();
        let acc = store.create_account("7F3A92", "seed_demo").unwrap();
        let alias = acc.alias.clone();

        let r1 = store
            .derive_receive_address(&alias, "seed_demo", false, Some("Pedido #1".into()))
            .unwrap();
        let r2 = store
            .derive_receive_address(&alias, "seed_demo", true, Some("Pedido | #2".into()))
            .unwrap();

        assert_ne!(r1.address, r2.address);
        assert!(r1.address.starts_with("dnk2"));
        assert!(r2.address.starts_with("dnks2"));
        assert!(validate_dnk_address_format(&r1.address).is_ok());
        assert!(validate_dnk_address_format(&r2.address).is_ok());
        let account = &store.accounts[0];
        assert!(account
            .key_material
            .owns_derived_address(&r1.address, 3)
            .is_some());
        assert_eq!(
            account_id_from_secret(&account.key_material.transparent_signing_key(r1.index))
                .unwrap(),
            transparent_account_id(&r1.address).unwrap()
        );
        assert_eq!(
            parse_stealth_address(&r2.address).unwrap(),
            account.key_material.stealth_keys(r2.index).public_address()
        );

        let all = store.all_addresses_for_alias(&alias).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(store.resolve_recipient(&alias).unwrap(), all[0]);
    }

    #[test]
    fn deriving_an_address_fails_when_the_index_is_exhausted() {
        let mut store = WalletStore::new();
        let account = store.create_account("7F3A92", "seed").unwrap();
        let alias = account.alias.clone();
        account.next_index = u32::MAX;
        assert_eq!(
            store.derive_receive_address(&alias, "", false, None),
            Err(WalletError::AddressIndexExhausted)
        );
        assert_eq!(store.accounts[0].receive_addresses.len(), 1);
    }

    #[test]
    fn atomic_save_and_load_preserves_labels_and_version_3() {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "sul_wallet_test_{}_{}",
            std::process::id(),
            WALLET_TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));

        let mut store = WalletStore::new();
        let acc = store.create_account("7F3A92", "seed_demo").unwrap();
        let alias = acc.alias.clone();
        let _ = store
            .derive_receive_address(&alias, "seed_demo", true, Some("Fatura | 42".into()))
            .unwrap();

        let path = store.save_to_dir(&dir).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.starts_with("version=3\n"));

        let loaded = WalletStore::load_from_dir(&dir).unwrap();
        assert_eq!(loaded, store);
        assert_eq!(
            loaded.accounts[0].receive_addresses[1].label.as_deref(),
            Some("Fatura | 42")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_legacy_version_1_store_format() {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "sul_wallet_v1_test_{}_{}",
            std::process::id(),
            WALLET_TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();

        let legacy_alias = format_alias("7F3A92").unwrap();
        let legacy_addr = format!("dnk1{}", "ab".repeat(32));
        let content = format!(
            "version=1\naccount|{legacy_alias}|{legacy_addr}|1\nrecv|{legacy_alias}|0|false|{legacy_addr}\ndir|{legacy_alias}|{legacy_addr}\n"
        );
        fs::write(dir.join(WALLET_FILE_NAME), content).unwrap();

        let loaded = WalletStore::load_from_dir(&dir).unwrap();
        assert_eq!(loaded.accounts.len(), 1);
        assert_eq!(loaded.accounts[0].primary_address, legacy_addr);
        assert_eq!(
            loaded.resolve_recipient(&legacy_alias).unwrap(),
            legacy_addr
        );
        loaded.save_to_dir(&dir).unwrap();
        assert_eq!(WalletStore::load_from_dir(&dir).unwrap(), loaded);

        let _ = fs::remove_dir_all(&dir);
    }
}
