use std::collections::HashMap;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;

use crate::monetary::{BlockSummary, MonetaryState};

pub type AccountId = String;
pub type SigningKey = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TransferSignature {
    pub nonce: [u8; 32],
    pub response: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TransferTx {
    pub from: AccountId,
    pub to: AccountId,
    pub amount_atomic: u128,
    pub signature: TransferSignature,
}

impl TransferTx {
    pub fn signed(
        secret_key: &SigningKey,
        chain_id: &[u8; 32],
        to: AccountId,
        amount_atomic: u128,
    ) -> Result<Self, LedgerError> {
        let secret =
            canonical_signing_scalar(secret_key).ok_or(LedgerError::InvalidAuthorization)?;
        if secret == Scalar::ZERO {
            return Err(LedgerError::InvalidAuthorization);
        }
        parse_account_id(&to).ok_or(LedgerError::InvalidAccountId)?;

        let public_key = secret * RISTRETTO_BASEPOINT_POINT;
        let from = encode_account_id(public_key.compress().to_bytes());
        let mut tx = Self {
            from,
            to,
            amount_atomic,
            signature: TransferSignature {
                nonce: [0; 32],
                response: [0; 32],
            },
        };
        tx.signature = sign_transfer(secret, chain_id, tx.digest());
        Ok(tx)
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SUL_TRANSPARENT_TRANSFER_V2");
        hasher.update(&(self.from.len() as u64).to_le_bytes());
        hasher.update(self.from.as_bytes());
        hasher.update(&(self.to.len() as u64).to_le_bytes());
        hasher.update(self.to.as_bytes());
        hasher.update(&self.amount_atomic.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn authorization_id(&self, chain_id: &[u8; 32]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SUL_TRANSPARENT_AUTHORIZATION_V1");
        hasher.update(chain_id);
        hasher.update(&self.digest());
        hasher.update(&self.signature.nonce);
        hasher.update(&self.signature.response);
        *hasher.finalize().as_bytes()
    }

    pub fn verify_authorization(&self, chain_id: &[u8; 32]) -> bool {
        let Some(public_key) = parse_account_id(&self.from) else {
            return false;
        };
        if parse_account_id(&self.to).is_none() {
            return false;
        }
        let Some(nonce) = CompressedRistretto(self.signature.nonce).decompress() else {
            return false;
        };
        let Some(response) = canonical_signing_scalar(&self.signature.response) else {
            return false;
        };
        if public_key == curve25519_dalek::ristretto::RistrettoPoint::default()
            || nonce == curve25519_dalek::ristretto::RistrettoPoint::default()
        {
            return false;
        }
        let challenge = transfer_challenge(chain_id, self.digest(), &self.signature.nonce);
        response * RISTRETTO_BASEPOINT_POINT == nonce + challenge * public_key
    }
}

pub fn account_id_from_secret(secret_key: &SigningKey) -> Result<AccountId, LedgerError> {
    let secret = canonical_signing_scalar(secret_key).ok_or(LedgerError::InvalidAuthorization)?;
    if secret == Scalar::ZERO {
        return Err(LedgerError::InvalidAuthorization);
    }
    Ok(encode_account_id(
        (secret * RISTRETTO_BASEPOINT_POINT).compress().to_bytes(),
    ))
}

pub fn parse_signing_key(value: &str) -> Result<SigningKey, LedgerError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(LedgerError::InvalidAuthorization);
    }
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| LedgerError::InvalidAuthorization)?;
    }
    if canonical_signing_scalar(&key).is_none() {
        return Err(LedgerError::InvalidAuthorization);
    }
    Ok(key)
}

fn sign_transfer(secret: Scalar, chain_id: &[u8; 32], message: [u8; 32]) -> TransferSignature {
    let nonce = Scalar::random(&mut OsRng);
    let nonce_point = (nonce * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
    let challenge = transfer_challenge(chain_id, message, &nonce_point);
    TransferSignature {
        nonce: nonce_point,
        response: (nonce + challenge * secret).to_bytes(),
    }
}

fn transfer_challenge(chain_id: &[u8; 32], message: [u8; 32], nonce: &[u8; 32]) -> Scalar {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SUL_TRANSPARENT_SCHNORR_V2");
    hasher.update(chain_id);
    hasher.update(&message);
    hasher.update(nonce);
    let mut wide = [0; 64];
    hasher.finalize_xof().fill(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn canonical_signing_scalar(bytes: &[u8; 32]) -> Option<Scalar> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*bytes))
}

fn parse_account_id(account: &str) -> Option<curve25519_dalek::ristretto::RistrettoPoint> {
    if account.len() != 64 || !account.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&account[index * 2..index * 2 + 2], 16).ok()?;
    }
    if encode_account_id(bytes) != account {
        return None;
    }
    let public_key = CompressedRistretto(bytes).decompress()?;
    (public_key != curve25519_dalek::ristretto::RistrettoPoint::default()).then_some(public_key)
}

fn encode_account_id(bytes: [u8; 32]) -> AccountId {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    AccountNotFound(AccountId),
    InsufficientBalance {
        account: AccountId,
        required: u128,
        available: u128,
    },
    InvalidAccountId,
    InvalidAuthorization,
    ZeroAmount,
    SameAccount(AccountId),
    ArithmeticOverflow,
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccountNotFound(account) => write!(f, "account not found: {account}"),
            Self::InvalidAccountId => write!(f, "account ID is not a canonical public key"),
            Self::InvalidAuthorization => write!(f, "invalid transfer authorization"),
            Self::InsufficientBalance {
                account,
                required,
                available,
            } => write!(
                f,
                "insufficient balance in {account}: required {required}, available {available}"
            ),
            Self::ZeroAmount => write!(f, "amount must be greater than zero"),
            Self::SameAccount(account) => {
                write!(f, "source and destination accounts are the same: {account}")
            }
            Self::ArithmeticOverflow => write!(f, "arithmetic overflow"),
        }
    }
}

impl std::error::Error for LedgerError {}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Ledger {
    pub balances: HashMap<AccountId, u128>,
}

impl Ledger {
    pub fn new() -> Self {
        Self {
            balances: HashMap::new(),
        }
    }

    /// Creates or updates an account balance.
    pub fn set_balance(&mut self, account: impl Into<String>, balance_atomic: u128) {
        self.balances.insert(account.into(), balance_atomic);
    }

    pub fn balance_of(&self, account: &str) -> u128 {
        self.balances.get(account).copied().unwrap_or(0)
    }

    /// Sums the balances of all accounts.
    pub fn total_account_supply(&self) -> Result<u128, LedgerError> {
        self.balances.values().try_fold(0u128, |acc, &bal| {
            acc.checked_add(bal).ok_or(LedgerError::ArithmeticOverflow)
        })
    }

    /// Applies a transfer and debits the sender's discount.
    pub fn apply_transfer(
        &mut self,
        tx: &TransferTx,
        chain_id: &[u8; 32],
        discount_atomic: u128,
    ) -> Result<(), LedgerError> {
        if !tx.verify_authorization(chain_id) {
            return Err(LedgerError::InvalidAuthorization);
        }
        if tx.amount_atomic == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if tx.from == tx.to {
            return Err(LedgerError::SameAccount(tx.from.clone()));
        }

        let total_debit = tx
            .amount_atomic
            .checked_add(discount_atomic)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        let sender_bal = self
            .balances
            .get(&tx.from)
            .copied()
            .ok_or_else(|| LedgerError::AccountNotFound(tx.from.clone()))?;

        if sender_bal < total_debit {
            return Err(LedgerError::InsufficientBalance {
                account: tx.from.clone(),
                required: total_debit,
                available: sender_bal,
            });
        }

        let receiver_bal = self
            .balances
            .get(&tx.to)
            .copied()
            .ok_or_else(|| LedgerError::AccountNotFound(tx.to.clone()))?;
        let new_sender_bal = sender_bal
            .checked_sub(total_debit)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_receiver_bal = receiver_bal
            .checked_add(tx.amount_atomic)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        self.balances.insert(tx.from.clone(), new_sender_bal);
        self.balances.insert(tx.to.clone(), new_receiver_bal);

        Ok(())
    }

    /// Applies the block atomically and credits the miner with emission and pool rewards.
    pub fn apply_block(
        &mut self,
        state: &mut MonetaryState,
        chain_id: &[u8; 32],
        txs: &[TransferTx],
        miner_id: impl Into<String>,
        occupancy_ppm: u128,
    ) -> Result<BlockSummary, LedgerError> {
        let miner = miner_id.into();
        let ledger_snapshot = self.balances.clone();
        let state_snapshot = state.clone();

        if !self.balances.contains_key(&miner) {
            self.balances.insert(miner.clone(), 0);
        }

        let mut amounts_atomic = Vec::with_capacity(txs.len());

        for tx in txs {
            let discount = MonetaryState::calculate_tx_discount(tx.amount_atomic, occupancy_ppm);
            if let Err(err) = self.apply_transfer(tx, chain_id, discount) {
                self.balances = ledger_snapshot;
                *state = state_snapshot;
                return Err(err);
            }
            amounts_atomic.push(tx.amount_atomic);
        }

        let summary = match state.process_block(&amounts_atomic, occupancy_ppm) {
            Ok(summary) => summary,
            Err(crate::monetary::MonetaryError::ArithmeticOverflow) => {
                self.balances = ledger_snapshot;
                *state = state_snapshot;
                return Err(LedgerError::ArithmeticOverflow);
            }
        };

        let miner_bal = self.balance_of(&miner);
        match miner_bal.checked_add(summary.total_miner_reward) {
            Some(new_miner_bal) => {
                self.balances.insert(miner, new_miner_bal);
            }
            None => {
                self.balances = ledger_snapshot;
                *state = state_snapshot;
                return Err(LedgerError::ArithmeticOverflow);
            }
        }

        Ok(summary)
    }
}

impl Default for Ledger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
pub(crate) fn test_signing_key(index: u64) -> SigningKey {
    Scalar::from(index).to_bytes()
}

#[cfg(test)]
pub(crate) fn test_account(index: u64) -> AccountId {
    account_id_from_secret(&test_signing_key(index)).expect("test key is valid")
}

#[cfg(test)]
pub(crate) fn test_chain_id() -> &'static [u8; 32] {
    static CHAIN_ID: [u8; 32] = [0xC7; 32];
    &CHAIN_ID
}

#[cfg(test)]
pub(crate) fn test_transfer(
    chain_id: &[u8; 32],
    from: u64,
    to: u64,
    amount_atomic: u128,
) -> TransferTx {
    TransferTx::signed(
        &test_signing_key(from),
        chain_id,
        test_account(to),
        amount_atomic,
    )
    .expect("test transfer is valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::ATOMIC_UNITS_PER_SUL;

    #[test]
    fn transfer_applies_discount_and_credits_miner_reward() {
        let mut state = MonetaryState::new(1_000, 200);
        let mut ledger = Ledger::new();
        let alice = test_account(1);
        let bob = test_account(2);
        ledger.set_balance(alice.clone(), 500 * ATOMIC_UNITS_PER_SUL);
        ledger.set_balance(bob.clone(), 500 * ATOMIC_UNITS_PER_SUL);

        let amount = 100 * ATOMIC_UNITS_PER_SUL;
        let expected_discount = MonetaryState::calculate_tx_discount(amount, 500_000);
        let txs = vec![test_transfer(test_chain_id(), 1, 2, amount)];

        let summary = ledger
            .apply_block(&mut state, test_chain_id(), &txs, "miner_1", 500_000)
            .expect("block should be valid");

        assert_eq!(
            ledger.balance_of(&alice),
            500 * ATOMIC_UNITS_PER_SUL - amount - expected_discount
        );
        assert_eq!(ledger.balance_of(&bob), 500 * ATOMIC_UNITS_PER_SUL + amount);
        assert_eq!(ledger.balance_of("miner_1"), summary.total_miner_reward);
        assert_eq!(
            ledger.total_account_supply().unwrap(),
            1_000 * ATOMIC_UNITS_PER_SUL + summary.block_emission - summary.burned_in_block
                + summary.pool_payout_to_miner
        );
    }

    #[test]
    fn insufficient_balance_rolls_back_block_changes() {
        let mut state = MonetaryState::new(1_000, 200);
        let mut ledger = Ledger::new();
        let alice = test_account(1);
        let bob = test_account(2);
        ledger.set_balance(alice.clone(), 10 * ATOMIC_UNITS_PER_SUL);
        ledger.set_balance(bob.clone(), 0);

        let txs = vec![test_transfer(
            test_chain_id(),
            1,
            2,
            50 * ATOMIC_UNITS_PER_SUL,
        )];

        let err = ledger
            .apply_block(&mut state, test_chain_id(), &txs, "miner_1", 200_000)
            .unwrap_err();

        assert!(matches!(err, LedgerError::InsufficientBalance { .. }));
        assert_eq!(ledger.balance_of(&alice), 10 * ATOMIC_UNITS_PER_SUL);
        assert_eq!(ledger.balance_of(&bob), 0);
        assert_eq!(state.block_height, 0);
    }

    #[test]
    fn transfer_receiver_overflow_is_atomic() {
        let mut ledger = Ledger::new();
        let alice = test_account(1);
        let bob = test_account(2);
        ledger.set_balance(alice.clone(), 10);
        ledger.set_balance(bob.clone(), u128::MAX);
        let tx = test_transfer(test_chain_id(), 1, 2, 1);

        assert!(matches!(
            ledger.apply_transfer(&tx, test_chain_id(), 0),
            Err(LedgerError::ArithmeticOverflow)
        ));
        assert_eq!(ledger.balance_of(&alice), 10);
        assert_eq!(ledger.balance_of(&bob), u128::MAX);
    }

    #[test]
    fn monetary_overflow_rolls_back_block_balances_and_state() {
        let mut state = MonetaryState::new(1_000, 200);
        state.total_supply = u128::MAX;
        let original_state = state.clone();
        let mut ledger = Ledger::new();
        let alice = test_account(1);
        let bob = test_account(2);
        ledger.set_balance(alice.clone(), 100 * ATOMIC_UNITS_PER_SUL);
        ledger.set_balance(bob.clone(), 0);

        let txs = [test_transfer(test_chain_id(), 1, 2, ATOMIC_UNITS_PER_SUL)];

        assert_eq!(
            ledger.apply_block(&mut state, test_chain_id(), &txs, "miner", 0),
            Err(LedgerError::ArithmeticOverflow)
        );
        assert_eq!(ledger.balance_of(&alice), 100 * ATOMIC_UNITS_PER_SUL);
        assert_eq!(ledger.balance_of(&bob), 0);
        assert_eq!(ledger.balance_of("miner"), 0);
        assert_eq!(state, original_state);
    }

    #[test]
    fn invalid_signature_is_rejected_without_changing_balances() {
        let mut ledger = Ledger::new();
        let alice = test_account(1);
        let bob = test_account(2);
        ledger.set_balance(alice.clone(), 100 * ATOMIC_UNITS_PER_SUL);
        ledger.set_balance(bob, 0);
        let before = ledger.balances.clone();
        let mut tx = test_transfer(test_chain_id(), 1, 2, ATOMIC_UNITS_PER_SUL);
        tx.signature.response[0] ^= 1;

        assert_eq!(
            ledger.apply_transfer(&tx, test_chain_id(), 0),
            Err(LedgerError::InvalidAuthorization)
        );
        assert_eq!(ledger.balances, before);
    }

    #[test]
    fn transfer_authorization_is_bound_to_chain_id() {
        let chain_a = [0xA1; 32];
        let chain_b = [0xB2; 32];
        let tx = TransferTx::signed(
            &test_signing_key(1),
            &chain_a,
            test_account(2),
            ATOMIC_UNITS_PER_SUL,
        )
        .unwrap();

        assert!(tx.verify_authorization(&chain_a));
        assert!(!tx.verify_authorization(&chain_b));
    }
}
