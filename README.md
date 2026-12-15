# `sul_core` — Algorithmic Monetary Kernel for Denax (`DNK`)

[![Language](https://shields.io)](https://rust-lang.org)
[![Asset](https://shields.io)](#architecture-sul_core-vs-denax-dnk)
[![Monetary Policy](https://shields.io)](#monetary-parameters)

**`sul_core`** is a deterministic, open-source monetary kernel built in **Rust** that powers **Denax (`DNK`)**—a decentralized algorithmic currency governed by explicit, verifiable economic rules rather than discretionary intervention.

---

## Architecture: `sul_core` vs. Denax (`DNK`)

To ensure technical rigor and institutional clarity, the ecosystem separates the protocol infrastructure from the circulating unit of account:

* **`sul_core` (The Kernel):** The Rust-based consensus and state execution engine (`MonetaryState`). It processes transactions, tracks network occupancy moving averages, and enforces deterministic issuance and burn rules using integer arithmetic.
* **Denax — Ticker `DNK` (The Native Currency):** The monetary asset circulating on `sul_core`. The name **Denax** combines the classical Roman *denarius* (unit of account and measure) with **X** (dynamic network scaling), while the ticker **`DNK`** pays tribute to **Milton Friedman’s *k*-percent rule**, anchoring the protocol to a strict annual expansion cap.

In short: **SUL** and `sul_core` identify the technical kernel, crate, consensus, privacy, state, persistence, networking, and architecture; **Denax (`DNK`)** is the public transaction currency and unit shown by CLI/RPC formatting.

---

## Economic Foundations

Denax is engineered to overcome both arbitrary fiat inflation and the deflationary rigidity of fixed-supply cryptocurrencies:

1. **Equation of Exchange (Irving Fisher, 1911):** Grounded in $M \cdot V = P \cdot Y$, `sul_core` modulates the money supply ($M$) in response to transaction velocity ($V$) and real network activity ($Y$) to promote long-term purchasing power stability.
2. **Rules Over Discretion (Milton Friedman, 1960):** All supply adjustments execute through immutable formulas, capping annual gross issuance at **+2.0%**.
3. **Debt-Deflation Protection (Fisher, 1933; Eichengreen & Temin, 2000):** To prevent hoarding and contractionary spirals during high-demand regimes, the kernel enforces a hard net contraction floor of **-0.5% per year** (-0.125% per quarter), recycling excess fees via a **144-block pool**.

---

## Monetary Parameters

| Parameter | Rule / Bound in `sul_core` | Economic Purpose |
| :--- | :--- | :--- |
| **Native Asset** | Denax (`DNK`) | Algorithmic unit of account and medium of exchange. |
| **Atomic Precision** | $10^8$ (`1 DNK = 100,000,000` units) | Deterministic `u128` integer math with zero floating-point drift. |
| **Annual Issuance Corridor** | **+0.5% to +2.0% p.a.** | Scales with network occupancy while enforcing a strict 2.0% cap. |
| **Net Contraction Floor** | **-0.5% p.a.** (-0.125% / quarter) | Prevents severe monetary contraction and *debt-deflation* traps. |
| **Transaction Discount ($\tau_{\text{mod}}$)** | **0.05% to 0.25%** (capped at **0.25 DNK**) | Drains excess liquidity proportionally without penalizing large transfers. |
| **Overflow Valve** | **144-block window** | Recycles excess transaction discounts once the quarterly burn cap is reached. |

---

## Documentation

* **Litepaper (Executive Overview):** [`Litepaper_pt-BR.md`](./LITEPAPER.md) — High-level economic thesis and supply dynamics of Denax (`DNK`).
* **Technical Whitepaper (Full Math & Rust Specs):** [`Whitepaper_pt-BR.md`](./Whitepaper.md) — Complete LaTeX equations, regime stress analysis, academic references, and `MonetaryState` specifications.

---

## Getting Started (Development)

### Prerequisites
* [Rust Toolchain](https://rust-lang.orgtools/install) (stable, 2021 edition or later)

### Build & Test
```bash
# Clone the repository
git clone https://github.com
cd sul_core

# Build the kernel
cargo build --release

# Run deterministic monetary unit tests
cargo test
```

### Live pending transactions

The wallet's pending view is separate from the confirmed ledger balance. It lists
every transaction in the daemon's current mempool. Transparent discounts are
estimates only when a reference occupancy is supplied; confidential discounts
come from the transaction. Confidential output amounts remain hidden. A
confidential transaction without a recognized output is not necessarily
unrelated: outgoing confidential spends are not detected by this scan.

The `run` daemon enables its local RPC by default and requires externally
provisioned TLS credentials. Use DER-encoded certificates and PKCS#8 DER private
keys: the server certificate must be valid for `localhost`, and the client and
server certificates must permit their respective TLS authentication roles.
Provide CA certificates that directly validate the respective peer certificate.
Protect private-key files using operating-system access controls.

```text
sul-node run --peer-id node1 --rpc-cert server.der --rpc-key server-key.der --rpc-client-ca client-ca.der
sul-node pending --alias DNK-XXXXXX-D --wallet-dir PATH --rpc-cert client.der --rpc-key client-key.der --rpc-server-ca server-ca.der --occupancy-ppm 500000
```

Both use `127.0.0.1:18444` by default; `--rpc-addr` accepts only a loopback
address. Omit `--occupancy-ppm` to leave transparent discounts unknown. The
wallet and its secret keys remain on the CLI side; the authenticated daemon
returns a bounded snapshot of its in-memory mempool, not a disk snapshot.
Connection, authentication and size-limit failures are reported explicitly.
The existing `send` command operates on its own persisted node state; it does
not submit to a separately running daemon through this read-only local RPC.
To run a node without the local service, use `--rpc-enabled false`; without
credentials and without this explicit opt-out, daemon startup fails.

P2P peer authentication uses a dedicated shared key, never the public
`network_id`: `run` requires `--peer-auth-key-file` (64 hex characters) and
accepts `--pin-peers id=<64 hex TLS certificate fingerprint>,...`. Once any peer
is pinned, only pinned peers with a matching fingerprint are accepted.
`P2pNode::new` generates a random key, so peers do not authenticate until a
shared key is set with `with_peer_auth_key`.

P2P hello proofs now derive a separate key for each peer ID, so nodes using the
old hello proof are incompatible. The default derivation uses the public peer ID
and does **not** authenticate an identity against impersonation. Embedders can
configure the same secret on all participating `P2pNode`s with
`with_peer_auth_key`, and pin expected peer certificates using
`with_pinned_fingerprint` and `TcpPeerTransport::pin_peer_fingerprint` (or
`connect_peer_with_fingerprint` for outgoing connections). The daemon does not
currently expose these settings and generates a new TLS certificate on startup;
without externally configured pins, its peer identities are not authenticated.

Block occupancy is consensus-derived from the number of included transactions
relative to the protocol transaction limit. Miners may omit `--occupancy-ppm`;
when supplied, it must equal that objective value. Transaction challenges may
use a conservative occupancy estimate, but cannot understate block occupancy.
Blocks must not repeat a hybrid transaction ID within the block or its canonical
ancestry. This consensus change also rejects existing snapshots containing such
duplicates; nodes must upgrade together to enforce the same rule.
Block header version 1 is active from genesis at every height; no later header
version or activation height has been defined.

`DiskStore::load_engine_snapshot` validates canonical header history and
replayed state, but does **not** verify actual proof of work. For full PoW
verification, use `load_and_verify_engine_snapshot` with a real RandomX hasher.
The existing CLI and daemon snapshot-loading paths use the former method.

New wallet addresses use versioned `dnk2` transparent and `dnks2` stealth
formats. They encode protocol-compatible public keys; transparent account IDs
are the hexadecimal key following `dnk2`. Legacy `dnk1` and `dnks1` wallet
records remain readable and are not rewritten as new addresses. Their old hash
payloads do not provide recoverable signing or stealth public keys. Confidential
scanning continues to recognize outputs addressed to the legacy seed-derived
stealth keys as well as new indexed stealth addresses.

---

## License

This project is open-source. Please refer to the `LICENSE` file in this repository for usage and distribution terms.
