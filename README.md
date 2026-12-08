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
* **Technical Whitepaper (Full Math & Rust Specs):** [`Whitepaper_pt-BR.md`](./Projeto%20SUL.md) — Complete LaTeX equations, regime stress analysis, academic references, and `MonetaryState` specifications.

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

---

## License

This project is open-source. Please refer to the `LICENSE` file in this repository for usage and distribution terms.
