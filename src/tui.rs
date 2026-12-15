use std::fmt;
use std::io::{self, BufRead, Write};

use crate::params::ATOMIC_UNITS_PER_DNK;
use crate::pow_randomx::RandomXHasher;
use crate::rpc_cli::{run_cli_args, NodeRpc, RpcError};
use crate::wallet::WalletStore;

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

impl TuiDashboardState {
    pub fn from_rpc(
        rpc: &NodeRpc<'_>,
        account: &str,
        alias: &str,
        network: &str,
        peers: usize,
    ) -> Self {
        let status = rpc.status();
        let balance = rpc.balance(account);
        let sync_status = if status.height.is_some() {
            "Sync"
        } else {
            "Genesis/Idle"
        };

        let sample_txs = vec![
            TuiTxRow {
                timestamp: "10/12/2026 19:15".into(),
                tx_type: "Recebido".into(),
                amount_dnk: "+250.00000000".into(),
                status: match status.height {
                    Some(h) => format!("Confirmado (#{h})"),
                    None => "Confirmado (#14.820)".into(),
                },
                alias: alias.to_string(),
                address: account.to_string(),
            },
            TuiTxRow {
                timestamp: "09/12/2026 14:02".into(),
                tx_type: "Enviado".into(),
                amount_dnk: "-45.50000000".into(),
                status: "Confirmado (#14.510)".into(),
                alias: alias.to_string(),
                address: account.to_string(),
            },
            TuiTxRow {
                timestamp: "08/12/2026 09:40".into(),
                tx_type: "Mineracao".into(),
                amount_dnk: "+2.15000000".into(),
                status: "Confirmado (#14.102)".into(),
                alias: alias.to_string(),
                address: account.to_string(),
            },
        ];

        Self {
            version: "v0.1.0".into(),
            core_name: "sul_core".into(),
            network: network.into(),
            peers,
            sync_status: sync_status.into(),
            available_dnk: balance.dnk,
            pending_dnk: "0.00000000".into(),
            alias: alias.into(),
            address: account.into(),
            transactions: sample_txs,
            notice: None,
            show_qr: false,
        }
    }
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
        "┌─────────────────────┐".into(),
        "│ ███ ▄▄▄ █▀█▄█ ▄▄▄ ███ │".into(),
        "│ █▄█ █▄█ ▀▄▀▄▀ █▄█ █▄█ │".into(),
        "│ ▄▄▄ █ █ ▄▀█▀▄ █ █ ▄▄▄ │".into(),
        "│ █▄█ ▀▄▀ █▀▄▀█ ▀▄▀ █▄█ │".into(),
        "└─────────────────────┘".into(),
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

    out.push_str(&boxed_line("ULTIMAS TRANSACOES"));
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
        "e" | "enviar" => {
            let _ = run_cli_args(&["status".into()], rpc, hasher)?;
            state.notice = Some(
                "Fluxo [E] Enviar: use `sul-node send` ou aguarde integracao da carteira.".into(),
            );
            Ok(false)
        }
        "r" | "receber" => {
            let mut temp_store = WalletStore::new();
            if let Ok(acc) = temp_store.create_account("7F3A92", &state.alias) {
                let current_alias = acc.alias.clone();
                if let Ok(derived) = temp_store.derive_receive_address(
                    &current_alias,
                    "",
                    false,
                    Some("Recebimento TUI".into()),
                ) {
                    state.address = derived.address;
                    state.notice = Some(format!(
                        "Novo endereco gerado para {} (#{}): {}",
                        state.alias, derived.index, state.address
                    ));
                    return Ok(false);
                }
            }
            state.notice = Some(format!(
                "Receber em {} | Endereco: {}",
                state.alias, state.address
            ));
            Ok(false)
        }
        "h" | "historico" => {
            state.notice = Some(format!(
                "Historico exibindo {} registro(s) para {}.",
                state.transactions.len(),
                state.alias
            ));
            Ok(false)
        }
        "s" | "seed" => {
            let passphrase_buf = crate::wallet::SecretBytes::new(Vec::new());
            let _ = &passphrase_buf;
            state.notice = Some(format!(
                "Seed [{}]: segredos geridos via WalletStore + SecretBytes (zeroizacao ativa). Use a CLI com --wallet-dir para salvar/carregar cifrado.",
                state.alias
            ));
            Ok(false)
        }
        "" => Ok(false),
        other => {
            state.notice = Some(format!(
                "Comando '{}' nao reconhecido. Use [E], [R], [H], [S] ou [X].",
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
    let effective_alias = alias.unwrap_or(DEFAULT_WALLET_ALIAS);
    let mut state = TuiDashboardState::from_rpc(rpc, account, effective_alias, network, peers);

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        print!("{}", render_dashboard(&state));
        print!("Digite uma opcao ([E]/[R]/[H]/[S]/[X]) e pressione Enter: ");
        stdout
            .flush()
            .map_err(|e| RpcError::InvalidArgument(format!("stdout flush error: {e}")))?;

        let mut line = String::new();
        let bytes_read = stdin
            .lock()
            .read_line(&mut line)
            .map_err(|e| RpcError::InvalidArgument(format!("stdin read error: {e}")))?;

        if bytes_read == 0 {
            break;
        }

        let should_exit = handle_tui_action(&line, &mut state, rpc, hasher)?;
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
}
