use blake3::Hasher;
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub type KeyBytes32 = [u8; 32];
pub const WALLET_FILE_NAME: &str = "wallet_store.json";
pub const ALIAS_PREFIX: &str = "DNK";
pub const WALLET_STORE_VERSION: u32 = 2;

static WALLET_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    Io(String),
    InvalidAlias(String),
    UnknownAlias(String),
    Parse(String),
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "wallet I/O error: {msg}"),
            Self::InvalidAlias(msg) => write!(f, "invalid alias: {msg}"),
            Self::UnknownAlias(alias) => write!(f, "unknown alias: {alias}"),
            Self::Parse(msg) => write!(f, "wallet parse error: {msg}"),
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

    pub fn owns_derived_address(
        &self,
        candidate: &str,
        max_index_exclusive: u32,
    ) -> Option<DerivedAddress> {
        for idx in 0..max_index_exclusive {
            for kind in [AddressKind::Standard, AddressKind::Stealth] {
                let derived = self.derive_address(idx, kind);
                if derived.address == candidate {
                    return Some(derived);
                }
            }
        }
        None
    }
}

pub fn validate_dnk_address_format(addr: &str) -> Result<AddressKind, WalletError> {
    let trimmed = addr.trim();
    let (kind, rest) = if let Some(r) = trimmed.strip_prefix("dnks1") {
        (AddressKind::Stealth, r)
    } else if let Some(r) = trimmed.strip_prefix("dnk1") {
        (AddressKind::Standard, r)
    } else {
        return Err(WalletError::Parse(
            "address must start with 'dnk1' or 'dnks1'".into(),
        ));
    };

    if rest.len() != 64
        || !rest
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(WalletError::Parse(
            "address payload must be 64 lowercase hexadecimal characters".into(),
        ));
    }

    Ok(kind)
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
    if trimmed.len() % 2 != 0 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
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
            .derive_address(0, AddressKind::Standard)
            .address;
        let initial_recv = ReceiveAddress {
            index: 0,
            address: primary_address.clone(),
            label: Some("Principal".into()),
            confidential_stealth: false,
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
        acc.next_index = acc.next_index.saturating_add(1);
        let kind = if confidential_stealth {
            AddressKind::Stealth
        } else {
            AddressKind::Standard
        };
        let addr = acc.key_material.derive_address(idx, kind).address;
        let entry = ReceiveAddress {
            index: idx,
            address: addr,
            label,
            confidential_stealth,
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
            .ok_or_else(|| WalletError::UnknownAlias(valid_alias))?;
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

        write_atomic_file(&path, &serialized)?;
        Ok(path)
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self, WalletError> {
        cleanup_stale_temp_files(dir)?;
        let path = dir.join(WALLET_FILE_NAME);
        let content = fs::read_to_string(&path).map_err(|e| WalletError::Io(e.to_string()))?;
        let mut store = WalletStore::new();
        let mut acc_index_by_alias: HashMap<String, usize> = HashMap::new();
        let mut file_version: u32 = 1;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(ver_str) = trimmed.strip_prefix("version=") {
                file_version = ver_str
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
                        store.accounts[a_idx].receive_addresses.push(ReceiveAddress {
                            index,
                            address: (*addr).to_string(),
                            label: None,
                            confidential_stealth,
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
                        store.accounts[a_idx].receive_addresses.push(ReceiveAddress {
                            index,
                            address: (*addr).to_string(),
                            label,
                            confidential_stealth,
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(r1.address.starts_with("dnk1"));
        assert!(r2.address.starts_with("dnks1"));
        assert!(validate_dnk_address_format(&r1.address).is_ok());
        assert!(validate_dnk_address_format(&r2.address).is_ok());

        let all = store.all_addresses_for_alias(&alias).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(store.resolve_recipient(&alias).unwrap(), all[0]);
    }

    #[test]
    fn atomic_save_and_load_preserves_labels_and_version_2() {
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
        assert!(raw.starts_with("version=2\n"));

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
        
        let _ = fs::remove_dir_all(&dir);
    }
}