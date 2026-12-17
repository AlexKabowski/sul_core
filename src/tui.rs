use std::fmt;
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::antispam::{solve_micro_pow, AntiSpamChallenge};
use crate::chain_engine::{compute_objective_occupancy_ppm, MAX_BLOCK_TXS};
use crate::chain_state::HybridTx;
use crate::ledger::{account_id_from_secret, TransferTx};
use crate::monetary::MonetaryState;
use crate::params::ATOMIC_UNITS_PER_DNK;
use crate::pow_randomx::RandomXHasher;
use crate::rpc_cli::{NodeRpc, RpcError, DEFAULT_MAX_NONCE_ATTEMPTS};
use crate::wallet::{
    self, bytes_to_lower_hex, format_atomic_dnk, format_history_amount,
    scan_pending_mempool_for_alias, scan_wallet_history_for_alias, transparent_account_id,
    PendingAmountView, WalletStore,
};

pub const DEFAULT_WALLET_ALIAS: &str = "DNK-7F3A92-4";
const PANEL_WIDTH: usize = 78;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiTxRow {
    pub timestamp: String,
    pub tx_type: String,
    pub amount_dnk: String,
    pub status: String,
    pub alias: String,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiDashboardState {
    pub version: String,
    pub core_name: String,
    pub network: String,
    pub peers: usize,
    pub sync_status: String,
    pub available_dnk: String,
    pub pending_dnk: String,
    pub alias: String,
    pub address: String,
    pub transactions: Vec<TuiTxRow>,
    pub notice: Option<String>,
    pub show_qr: bool,
}

fn format_dnk_from_atomic(atomic: u128) -> String {
    format!(
        "{}.{:08}",
        atomic / ATOMIC_UNITS_PER_DNK,
        atomic % ATOMIC_UNITS_PER_DNK
    )
}

fn parse_dnk_input(value: &str) -> Result<u128, String> {
    let trimmed = value.trim();
    let mut parts = trimmed.split('.');
    let whole = parts.next().unwrap_or_default();
    let fraction = parts.next();
    if parts.next().is_some()
        || whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || fraction
            .is_some_and(|d| d.is_empty() || d.len() > 8 || !d.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("valor invalido; use formato decimal com ate 8 casas (ex.: 1.5)".into());
    }
    let whole_val = whole
        .parse::<u128>()
        .map_err(|e| format!("valor inteiro invalido: {e}"))?;
    let frac_val = fraction
        .map(|d| {
            format!("{d:0<8}")
                .parse::<u128>()
                .map_err(|e| format!("fracao invalida: {e}"))
        })
        .transpose()?
        .unwrap_or(0);
    whole_val
        .checked_mul(ATOMIC_UNITS_PER_DNK)
        .and_then(|v| v.checked_add(frac_val))
        .filter(|v| *v > 0)
        .ok_or_else(|| "valor deve ser maior que zero".into())
}

impl TuiDashboardState {
    pub fn from_rpc(
        rpc: &NodeRpc<'_>,
        account: &str,
        alias: &str,
        network: &str,
        peers: usize,
    ) -> Self {
        Self::from_rpc_with_wallet(rpc, account, alias, network, peers, None, None)
    }

    fn refresh_dashboard_from_live_state(
        state: &mut TuiDashboardState,
        rpc: &NodeRpc<'_>,
        store: Option<&WalletStore>,
        wallet_dir: Option<&Path>,
    ) {
        let loaded;
        let wallet = if let Some(store) = store {
            Some(store)
        } else if let Some(dir) = wallet_dir {
            loaded = WalletStore::load_from_dir(dir);
            loaded.as_ref().ok()
        } else {
            None
        };
        let Some(wallet) = wallet else {
            state.available_dnk = rpc.balance(&state.address).dnk;
            state.pending_dnk = "0.00000000".into();
            state.transactions.clear();
            return;
        };

        let account = match wallet.account_by_alias(&state.alias) {
            Ok(account) => account,
            Err(error) => {
                state.notice = Some(format!(
                    "Carteira indisponivel para {}: {error}",
                    state.alias
                ));
                return;
            }
        };
        state.address = account.primary_address.clone();
        let addresses = match wallet.all_addresses_for_alias(&state.alias) {
            Ok(addresses) => addresses,
            Err(error) => {
                state.notice = Some(format!("Enderecos indisponiveis: {error}"));
                return;
            }
        };
        let confirmed_atomic: u128 = addresses
            .iter()
            .filter_map(|address| transparent_account_id(address).ok())
            .fold(0u128, |total, account_id| {
                total.saturating_add(rpc.balance_atomic(account_id))
            });
        state.available_dnk = format_dnk_from_atomic(confirmed_atomic);

        let mut transactions = match scan_wallet_history_for_alias(wallet, rpc.engine, &state.alias)
        {
            Ok(history) => history
                .into_iter()
                .rev()
                .map(|entry| TuiTxRow {
                    timestamp: format!("#{}", entry.block_height),
                    tx_type: entry.kind_label,
                    amount_dnk: format_history_amount(&entry.amount),
                    status: "Confirmada".into(),
                    alias: entry.alias,
                    address: bytes_to_lower_hex(&entry.tx_digest),
                })
                .collect(),
            Err(error) => {
                state.notice = Some(format!("Historico indisponivel: {error}"));
                Vec::new()
            }
        };

        let occupancy = Some(compute_objective_occupancy_ppm(
            rpc.engine.mempool.len().min(MAX_BLOCK_TXS),
        ));
        let pending =
            match scan_pending_mempool_for_alias(wallet, rpc.engine, &state.alias, occupancy) {
                Ok(pending) => pending,
                Err(error) => {
                    state.notice = Some(format!("Mempool indisponivel: {error}"));
                    Vec::new()
                }
            };
        let mut pending_balance = 0u128;
        for summary in pending.into_iter().filter(|summary| summary.touches_wallet) {
            let (amount, signed) = match summary.amount_view {
                PendingAmountView::KnownAtomic { atomic, positive } => {
                    if positive {
                        pending_balance = pending_balance.saturating_add(atomic);
                        (format!("+{}", format_dnk_from_atomic(atomic)), true)
                    } else {
                        pending_balance = pending_balance.saturating_sub(atomic);
                        (format!("-{}", format_dnk_from_atomic(atomic)), true)
                    }
                }
                PendingAmountView::InternalTransfer { atomic } => {
                    (format!("+/-{}", format_dnk_from_atomic(atomic)), true)
                }
                PendingAmountView::ConfidentialHidden => ("Confidencial".into(), false),
                PendingAmountView::UnrelatedToWallet => continue,
            };
            let discount = summary
                .discount_atomic
                .map(format_atomic_dnk)
                .unwrap_or_else(|| "desconto desconhecido".into());
            transactions.push(TuiTxRow {
                timestamp: "Mempool".into(),
                tx_type: if signed { "Pendente" } else { "Stealth" }.into(),
                amount_dnk: amount,
                status: format!("Pendente ({discount})"),
                alias: state.alias.clone(),
                address: bytes_to_lower_hex(&summary.tx_digest),
            });
        }
        state.pending_dnk = format_dnk_from_atomic(pending_balance);
        state.transactions = transactions;
    }

    pub fn from_rpc_with_wallet(
        rpc: &NodeRpc<'_>,
        account: &str,
        alias: &str,
        network: &str,
        peers: usize,
        store: Option<&WalletStore>,
        wallet_dir: Option<&Path>,
    ) -> Self {
        let status = rpc.status();
        let balance = rpc.balance(account);
        let sync_status = if status.height.is_some() {
            "Sync"
        } else {
            "Genesis/Idle"
        };

        let mut s = Self {
            version: "v0.1.0".into(),
            core_name: "sul_core".into(),
            network: network.into(),
            peers,
            sync_status: sync_status.into(),
            available_dnk: balance.dnk,
            pending_dnk: "0.00000000".into(),
            alias: alias.into(),
            address: account.into(),
            transactions: Vec::new(),
            notice: None,
            show_qr: false,
        };
        refresh_dashboard_from_live_state(&mut s, rpc, store, wallet_dir);
        s
    }
}

fn refresh_dashboard_from_live_state(
    state: &mut TuiDashboardState,
    rpc: &NodeRpc<'_>,
    store: Option<&WalletStore>,
    wallet_dir: Option<&Path>,
) {
    TuiDashboardState::refresh_dashboard_from_live_state(state, rpc, store, wallet_dir);
}

fn boxed_line(content: &str) -> String {
    let inner_width = PANEL_WIDTH.saturating_sub(4);
    let truncated: String = content.chars().take(inner_width).collect();
    let char_len = truncated.chars().count();
    let padding = inner_width.saturating_sub(char_len);
    format!("│ {}{} │\n", truncated, " ".repeat(padding))
}

fn top_border() -> String {
    format!("┌{}┐\n", "─".repeat(PANEL_WIDTH.saturating_sub(2)))
}

fn mid_border() -> String {
    format!("├{}┤\n", "─".repeat(PANEL_WIDTH.saturating_sub(2)))
}

fn bottom_border() -> String {
    format!("└{}┘\n", "─".repeat(PANEL_WIDTH.saturating_sub(2)))
}

fn render_qr_block(alias: &str, address: &str) -> Vec<String> {
    vec![
        format!("QR CODE (Alias: {alias})"),
        "┌───────────────────────┐".into(),
        "│ ███ ▄▄▄ █▀█▄█ ▄▄▄ ███ │".into(),
        "│ █▄█ █▄█ ▀▄▀▄▀ █▄█ █▄█ │".into(),
        "│ ▄▄▄ █ █ ▄▀█▀▄ █ █ ▄▄▄ │".into(),
        "│ █▄█ ▀▄▀ █▀▄▀█ ▀▄▀ █▄█ │".into(),
        "└───────────────────────┘".into(),
        format!("Destino: {address}"),
    ]
}

pub fn render_dashboard(state: &TuiDashboardState) -> String {
    let mut out = String::new();

    out.push_str(&top_border());
    out.push_str(&boxed_line(&format!(
        "DENAX WALLET CLI {} ({})  [Rede: {}] [Peers: {}] [{}]",
        state.version, state.core_name, state.network, state.peers, state.sync_status
    )));
    out.push_str(&mid_border());

    out.push_str(&boxed_line(
        "SALDO DISPONIVEL                  ENDERECO PRINCIPAL",
    ));
    out.push_str(&boxed_line(&format!(
        "{:<34}Alias: {}",
        format!("{} DNK", state.available_dnk),
        state.alias
    )));
    out.push_str(&boxed_line(&format!(
        "[Pendente: {} DNK]         {}",
        state.pending_dnk, state.address
    )));
    out.push_str(&boxed_line(
        "                                  [Copiar: ]   [QR Code: Q]",
    ));
    out.push_str(&mid_border());

    if state.show_qr {
        for line in render_qr_block(&state.alias, &state.address) {
            out.push_str(&boxed_line(&line));
        }
        out.push_str(&mid_border());
    }

    out.push_str(&boxed_line("ULTIMAS TRANSACOES / MEMPOOL"));
    out.push_str(&boxed_line(
        "DATA/HORA          TIPO         VALOR (DNK)       STATUS / BLOCO",
    ));
    out.push_str(&boxed_line(&"─".repeat(PANEL_WIDTH.saturating_sub(4))));

    for tx in &state.transactions {
        out.push_str(&boxed_line(&format!(
            "{:<18} {:<12} {:<17} {}",
            tx.timestamp, tx.tx_type, tx.amount_dnk, tx.status
        )));
        out.push_str(&boxed_line(&format!("   {} | {}", tx.alias, tx.address)));
    }

    if let Some(note) = &state.notice {
        out.push_str(&mid_border());
        out.push_str(&boxed_line(&format!("AVISO: {note}")));
    }

    out.push_str(&mid_border());
    out.push_str(&boxed_line(
        "[E] Enviar   [R] Receber   [H] Historico   [S] Seed/Chaves   [X] Sair",
    ));
    out.push_str(&bottom_border());

    out
}

pub fn handle_tui_action<H: RandomXHasher>(
    input_line: &str,
    state: &mut TuiDashboardState,
    rpc: &mut NodeRpc<'_>,
    hasher: &H,
) -> Result<bool, RpcError> {
    let mut store_opt: Option<WalletStore> = None;
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    handle_tui_action_with_context(
        input_line,
        state,
        rpc,
        hasher,
        &mut store_opt,
        None,
        stdin.lock(),
        &mut stdout,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_tui_action_with_context<H: RandomXHasher, R: BufRead, W: Write>(
    input_line: &str,
    state: &mut TuiDashboardState,
    rpc: &mut NodeRpc<'_>,
    hasher: &H,
    store_opt: &mut Option<WalletStore>,
    wallet_dir: Option<&Path>,
    mut reader: R,
    writer: &mut W,
) -> Result<bool, RpcError> {
    let cmd = input_line.trim().to_lowercase();
    match cmd.as_str() {
        "x" | "sair" | "exit" => Ok(true),
        "q" | "qr" => {
            state.show_qr = !state.show_qr;
            state.notice = Some(if state.show_qr {
                format!("QR Code exibido para o alias {}.", state.alias)
            } else {
                "QR Code ocultado.".into()
            });
            Ok(false)
        }
        "r" | "receber" => {
            let store = store_opt.get_or_insert_with(|| {
                let mut s = WalletStore::new();
                let _ = s.create_account("7F3A92", &state.alias);
                s
            });
            if store.account_by_alias(&state.alias).is_err() {
                let _ = store.create_account("7F3A92", &state.alias);
            }
            match store.derive_receive_address(
                &state.alias,
                "",
                false,
                Some("Recebimento TUI".into()),
            ) {
                Ok(derived) => {
                    state.address = derived.address;
                    if let Some(dir) = wallet_dir {
                        let _ = store.save_to_dir(dir);
                    }
                    refresh_dashboard_from_live_state(state, rpc, Some(store), wallet_dir);
                    state.notice = Some(format!(
                        "Novo endereco (#{}) em {}: {}",
                        derived.index, state.alias, state.address
                    ));
                }
                Err(e) => {
                    state.notice = Some(format!("Falha ao derivar endereco: {e}"));
                }
            }
            Ok(false)
        }
        "e" | "enviar" => {
            let Some(store) = store_opt.as_ref() else {
                state.notice = Some("Nenhuma carteira carregada para assinar envio.".into());
                return Ok(false);
            };
            let Ok(acc) = store.account_by_alias(&state.alias) else {
                state.notice = Some(format!("Alias {} nao encontrado na carteira.", state.alias));
                return Ok(false);
            };
            let Ok(from_id) = transparent_account_id(&acc.primary_address) else {
                state.notice = Some("Endereco principal nao e transparente.".into());
                return Ok(false);
            };

            let _ = write!(writer, "Destino (alias DNK-XXXXXX-D ou endereco dnk2...): ");
            let _ = writer.flush();
            let mut dest_raw = String::new();
            if reader.read_line(&mut dest_raw).unwrap_or(0) == 0 {
                return Ok(true);
            }
            let resolved_to = match store.resolve_recipient(&dest_raw) {
                Ok(addr) => addr,
                Err(e) => {
                    state.notice = Some(format!("Destino invalido: {e}"));
                    return Ok(false);
                }
            };
            let to_id = match transparent_account_id(&resolved_to) {
                Ok(id) => id.to_string(),
                Err(e) => {
                    state.notice = Some(format!("Destino sem conta transparente: {e}"));
                    return Ok(false);
                }
            };

            let _ = write!(writer, "Valor em DNK (ex.: 1.5): ");
            let _ = writer.flush();
            let mut amt_raw = String::new();
            if reader.read_line(&mut amt_raw).unwrap_or(0) == 0 {
                return Ok(true);
            }
            let amount_atomic = match parse_dnk_input(&amt_raw) {
                Ok(v) => v,
                Err(e) => {
                    state.notice = Some(e);
                    return Ok(false);
                }
            };

            let next_occ = compute_objective_occupancy_ppm(
                rpc.engine
                    .mempool
                    .len()
                    .saturating_add(1)
                    .min(MAX_BLOCK_TXS),
            );
            let est_discount = MonetaryState::calculate_tx_discount(amount_atomic, next_occ);
            let _ = write!(
                writer,
                "Enviar {} para {} (desconto estimado: {})? [s/N]: ",
                format_atomic_dnk(amount_atomic),
                dest_raw.trim(),
                format_atomic_dnk(est_discount)
            );
            let _ = writer.flush();
            let mut confirm = String::new();
            if reader.read_line(&mut confirm).unwrap_or(0) == 0 {
                return Ok(true);
            }
            if !matches!(
                confirm.trim().to_lowercase().as_str(),
                "s" | "sim" | "y" | "yes"
            ) {
                state.notice = Some("Envio cancelado pelo usuario.".into());
                return Ok(false);
            }

            let signing_key = acc.key_material.transparent_signing_key(0);
            let from_account = account_id_from_secret(&signing_key)
                .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
            if from_account != from_id {
                state.notice = Some(
                    "Endereco principal da carteira nao corresponde a chave de assinatura.".into(),
                );
                return Ok(false);
            }
            let transfer =
                TransferTx::signed(&signing_key, &rpc.engine.genesis_seed, to_id, amount_atomic)
                    .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
            let challenge = AntiSpamChallenge {
                prev_block_hash: rpc.engine.tip_hash().unwrap_or([0; 32]),
                tx_digest: transfer.digest(),
                amount_atomic,
                occupancy_ppm: next_occ,
            };
            let tx = HybridTx::Transparent {
                nonce: solve_micro_pow(&challenge),
                challenge,
                tx: transfer,
            };

            match rpc.submit_tx(tx) {
                Ok(digest) => {
                    let _ = rpc.persist_snapshot();
                    refresh_dashboard_from_live_state(state, rpc, store_opt.as_ref(), wallet_dir);
                    let hex_tx: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                    state.notice = Some(format!(
                        "Tx enviada para mempool ({}): {}...",
                        format_atomic_dnk(amount_atomic),
                        &hex_tx[..12]
                    ));
                }
                Err(e) => {
                    state.notice = Some(format!("Falha ao enviar tx: {e}"));
                }
            }
            Ok(false)
        }
        "m" | "minerar" | "mine" => {
            let miner_target = if let Some(store) = store_opt.as_ref() {
                store
                    .account_by_alias(&state.alias)
                    .and_then(|a| transparent_account_id(&a.primary_address))
                    .map(str::to_string)
                    .unwrap_or_else(|_| state.address.clone())
            } else {
                state.address.clone()
            };
            let occ = compute_objective_occupancy_ppm(rpc.engine.mempool.len().min(MAX_BLOCK_TXS));
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_700_000_000);
            let target = rpc
                .engine
                .expected_next_difficulty_target()
                .map_err(RpcError::Chain)?;

            match rpc.mine_block_with_limit(
                hasher,
                &miner_target,
                now_secs,
                target,
                occ,
                DEFAULT_MAX_NONCE_ATTEMPTS,
            ) {
                Ok((mined, _report)) => {
                    refresh_dashboard_from_live_state(state, rpc, store_opt.as_ref(), wallet_dir);
                    state.notice = Some(format!(
                        "Bloco #{} minerado ({} tx(s)) para {}.",
                        mined.height, mined.transaction_count, state.alias
                    ));
                }
                Err(e) => {
                    state.notice = Some(format!("Falha na mineracao: {e}"));
                }
            }
            Ok(false)
        }
        "h" | "historico" => {
            refresh_dashboard_from_live_state(state, rpc, store_opt.as_ref(), wallet_dir);
            state.notice = Some(format!(
                "Historico atualizado ({} registro(s) para {}).",
                state.transactions.len(),
                state.alias
            ));
            Ok(false)
        }
        "s" | "seed" => {
            if let Some(store) = store_opt.as_ref() {
                if let Ok(acc) = store.account_by_alias(&state.alias) {
                    let seed_hex = bytes_to_lower_hex(&acc.key_material.master_seed);
                    state.notice = Some(format!(
                        "Alias {} | Seed hex: {}...{}",
                        state.alias,
                        &seed_hex[..10],
                        &seed_hex[seed_hex.len() - 8..]
                    ));
                    return Ok(false);
                }
            }
            state.notice = Some(format!(
                "Seed [{}]: segredos geridos via WalletStore.",
                state.alias
            ));
            Ok(false)
        }
        "" => {
            refresh_dashboard_from_live_state(state, rpc, store_opt.as_ref(), wallet_dir);
            Ok(false)
        }
        other => {
            state.notice = Some(format!(
                "Comando '{}' nao reconhecido. Use [E], [R], [M], [H], [S] ou [X].",
                other
            ));
            Ok(false)
        }
    }
}

pub fn run_tui_loop<H: RandomXHasher>(
    rpc: &mut NodeRpc<'_>,
    hasher: &H,
    account: &str,
    alias: Option<&str>,
    network: &str,
    peers: usize,
) -> Result<(), RpcError> {
    run_tui_loop_with_wallet_dir(rpc, hasher, account, alias, network, peers, None)
}

pub fn run_tui_loop_with_wallet_dir<H: RandomXHasher>(
    rpc: &mut NodeRpc<'_>,
    hasher: &H,
    account: &str,
    alias: Option<&str>,
    network: &str,
    peers: usize,
    wallet_dir: Option<&Path>,
) -> Result<(), RpcError> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    run_tui_loop_io(
        rpc,
        hasher,
        account,
        alias,
        network,
        peers,
        wallet_dir,
        stdin.lock(),
        &mut stdout,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_tui_loop_io<H: RandomXHasher, R: BufRead, W: Write>(
    rpc: &mut NodeRpc<'_>,
    hasher: &H,
    account: &str,
    alias: Option<&str>,
    network: &str,
    peers: usize,
    wallet_dir: Option<&Path>,
    mut reader: R,
    writer: &mut W,
) -> Result<(), RpcError> {
    let mut store_opt: Option<WalletStore> = None;
    let mut active_alias = alias.unwrap_or(DEFAULT_WALLET_ALIAS).to_string();
    let mut active_address = account.to_string();

    // Se um alias explicito foi passado via argumento, tenta carregar do disco ou criar.
    if let Some(explicit_alias) = alias {
        if let Some(dir) = wallet_dir {
            if let Ok(mut loaded) = WalletStore::load_from_dir(dir) {
                if let Ok(acc) = loaded.account_by_alias(explicit_alias) {
                    active_address = acc.primary_address.clone();
                } else if loaded.accounts.is_empty() {
                    let _ = loaded.create_account("7F3A92", explicit_alias);
                }
                store_opt = Some(loaded);
            }
        }
        active_alias = explicit_alias.to_string();
    } else if let Some(dir) = wallet_dir {
        // Menu inicial de carteira: criar nova carteira (sem senha por enquanto) ou carregar existente.
        let has_existing = dir.join(wallet::WALLET_FILE_NAME).exists();
        writeln!(writer, "=== DENAX WALLET TUI ===")
            .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
        writeln!(
            writer,
            "[1] Criar nova carteira (sem senha){}",
            if has_existing {
                "\n[2] Carregar carteira existente"
            } else {
                "\n[2] Carregar carteira existente (nenhuma encontrada no diretorio)"
            }
        )
        .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
        write!(writer, "Escolha [1/2] (ou Enter para padrao): ")
            .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
        writer
            .flush()
            .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;

        let mut choice = String::new();
        let read_n = reader
            .read_line(&mut choice)
            .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;

        if read_n > 0 {
            match choice.trim() {
                "1" => {
                    let mut ws =
                        WalletStore::load_from_dir(dir).unwrap_or_else(|_| WalletStore::new());
                    let created_alias = ws
                        .create_generated_account("tui-new-wallet")
                        .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
                    let acc = ws
                        .account_by_alias(&created_alias)
                        .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
                    active_alias = acc.alias.clone();
                    active_address = acc.primary_address.clone();
                    ws.save_to_dir(dir)
                        .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
                    store_opt = Some(ws);
                }
                "2" => {
                    let loaded = WalletStore::load_from_dir(dir).map_err(|e| {
                        RpcError::InvalidArgument(format!("erro ao carregar carteira: {e}"))
                    })?;
                    if let Some(acc) = loaded.accounts.first() {
                        active_alias = acc.alias.clone();
                        active_address = acc.primary_address.clone();
                    }
                    store_opt = Some(loaded);
                }
                _ => {
                    if has_existing {
                        if let Ok(loaded) = WalletStore::load_from_dir(dir) {
                            if let Some(acc) = loaded.accounts.first() {
                                active_alias = acc.alias.clone();
                                active_address = acc.primary_address.clone();
                            }
                            store_opt = Some(loaded);
                        }
                    }
                }
            }
        }
    }

    let mut state = TuiDashboardState::from_rpc_with_wallet(
        rpc,
        &active_address,
        &active_alias,
        network,
        peers,
        store_opt.as_ref(),
        wallet_dir,
    );

    loop {
        write!(writer, "{}", render_dashboard(&state))
            .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
        write!(
            writer,
            "Digite uma opcao ([E]/[R]/[M]/[H]/[S]/[X]) e pressione Enter: "
        )
        .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;
        writer
            .flush()
            .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;

        let mut line = String::new();
        let bytes_read = reader
            .read_line(&mut line)
            .map_err(|e| RpcError::InvalidArgument(e.to_string()))?;

        if bytes_read == 0 {
            break;
        }

        let should_exit = handle_tui_action_with_context(
            &line,
            &mut state,
            rpc,
            hasher,
            &mut store_opt,
            wallet_dir,
            &mut reader,
            writer,
        )?;
        if should_exit {
            break;
        }
    }

    Ok(())
}

impl fmt::Display for TuiTxRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} | {} | {} | {} | {} ({})",
            self.timestamp, self.tx_type, self.amount_dnk, self.status, self.alias, self.address
        )
    }
}

pub fn consolidate_balance_dnk(rpc: &NodeRpc<'_>, addresses: &[String]) -> String {
    let total_atomic: u128 = addresses.iter().fold(0u128, |acc, addr| {
        acc.saturating_add(rpc.balance_atomic(addr))
    });
    format!(
        "{}.{:08}",
        total_atomic / ATOMIC_UNITS_PER_DNK,
        total_atomic % ATOMIC_UNITS_PER_DNK
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_engine::ChainEngine;
    use crate::params::ATOMIC_UNITS_PER_DNK;
    use crate::pow_randomx::MockRandomXHasher;

    #[test]
    fn dashboard_renders_alias_and_subline_address() {
        let mut engine = ChainEngine::new([0x11; 32], 1_000, 125);
        engine
            .state
            .ledger
            .set_balance("acc_1".to_string(), 25 * ATOMIC_UNITS_PER_DNK);
        let rpc = NodeRpc::new(&mut engine, None);
        let state = TuiDashboardState::from_rpc(&rpc, "acc_1", "DNK-7F3A92-4", "Mainnet", 12);
        let rendered = render_dashboard(&state);

        assert!(rendered.contains("DENAX WALLET CLI v0.1.0 (sul_core)"));
        assert!(rendered.contains("DNK-7F3A92-4"));
        assert!(rendered.contains("acc_1"));
        assert!(rendered.contains("25.00000000 DNK"));
    }

    #[test]
    fn tui_action_x_exits_cleanly() {
        let mut engine = ChainEngine::new([0x22; 32], 1_000, 125);
        let mut rpc = NodeRpc::new(&mut engine, None);
        let hasher = MockRandomXHasher;
        let mut state = TuiDashboardState::from_rpc(&rpc, "acc_1", "DNK-7F3A92-4", "Mainnet", 0);

        let exit = handle_tui_action("x\n", &mut state, &mut rpc, &hasher).unwrap();
        assert!(exit);
    }

    #[test]
    fn tui_action_q_toggles_qr_block() {
        let mut engine = ChainEngine::new([0x33; 32], 1_000, 125);
        let mut rpc = NodeRpc::new(&mut engine, None);
        let hasher = MockRandomXHasher;
        let mut state = TuiDashboardState::from_rpc(&rpc, "acc_1", "DNK-7F3A92-4", "Mainnet", 0);

        let exit = handle_tui_action("q\n", &mut state, &mut rpc, &hasher).unwrap();
        assert!(!exit);
        assert!(state.show_qr);
        assert!(render_dashboard(&state).contains("QR CODE (Alias: DNK-7F3A92-4)"));
    }

    #[test]
    fn tui_create_wallet_and_mine_updates_real_state() {
        let dir = std::env::temp_dir().join(format!(
            "sul_tui_create_mine_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut engine = ChainEngine::new([0x44; 32], 1_000, 125);
        let mut rpc = NodeRpc::new(&mut engine, None);
        let hasher = MockRandomXHasher;

        let input = "1\nm\nx\n";
        let mut reader = io::Cursor::new(input.as_bytes());
        let mut output = Vec::new();

        run_tui_loop_io(
            &mut rpc,
            &hasher,
            "",
            None,
            "Devnet",
            0,
            Some(&dir),
            &mut reader,
            &mut output,
        )
        .unwrap();

        let rendered = String::from_utf8(output).unwrap();
        assert!(rendered.contains("Criar nova carteira (sem senha)"));
        assert!(!rendered.contains("10/12/2026"));
        assert_eq!(rpc.status().height, Some(0));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
