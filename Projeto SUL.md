# Projeto `sul_core` — Arquitetura Monetária, Regras Algorítmicas e Fundamentos Econômicos

> **Nota sobre matemática no GitHub:** Este documento utiliza blocos e expressões LaTeX (`$...$` e `$$...$$`), renderizados nativamente pelo GitHub Flavored Markdown.

---

## Sumário

- [1. Visão Geral e Propósito do Projeto](#1-visão-geral-e-propósito-do-projeto)
- [2. Fundamentos Econômicos e Citações de Referência](#2-fundamentos-econômicos-e-citações-de-referência)
  - [2.1 Identidade Quantitativa da Moeda e Nível de Preços](#21-identidade-quantitativa-da-moeda-e-nível-de-preços)
  - [2.2 Regras Algorítmicas vs. Discricionariedade](#22-regras-algorítmicas-vs-discricionariedade)
  - [2.3 Dívida-Deflação, Piso de Contração e Padrão-Ouro nos Anos 1930](#23-dívida-deflação-piso-de-contração-e-padrão-ouro-nos-anos-1930)
  - [2.4 Limites de Uma Regra Base Monetária e Mecanismos Complementares](#24-limites-de-uma-regra-base-monetária-e-mecanismos-complementares)
- [3. Regras Monetárias e Equações do Protocolo](#3-regras-monetárias-e-equações-do-protocolo)
  - [3.1 Emissão Anual Modulada e Emissão Trimestral](#31-emissão-anual-modulada-e-emissão-trimestral)
  - [3.2 Desconto por Transação e Teto Unitário](#32-desconto-por-transação-e-teto-unitário)
  - [3.3 Cota Trimestral de Contração, Orçamento de Queima e Pool de 144 Blocos](#33-cota-trimestral-de-contração-orçamento-de-queima-e-pool-de-144-blocos)
- [4. Comportamento em Diferentes Regimes e Escalas](#4-comportamento-em-diferentes-regimes-e-escalas)
- [5. Diretrizes de Implementação em Rust (`MonetaryState`)](#5-diretrizes-de-implementação-em-rust-monetarystate)
- [6. Referências Bibliográficas](#6-referências-bibliográficas)

---

## 1. Visão Geral e Propósito do Projeto

O `sul_core` é um protocolo monetário algorítmico e descentralizado, que emite e gerencia a moeda nativa Denax (DNK), concebido para operar com **regras explícitas, previsíveis e verificáveis** na gestão da base monetária ($M$), buscando estabilidade monetária de longo prazo e contenção de extremos cíclicos sem depender de decisões discricionárias de autoridades monetárias (Friedman, 1960; Fisher, 1911).

Na teoria monetária e na arquitetura do protocolo, o `sul_core` atua como uma **âncora de oferta monetária disciplinada e limitada por regras**: previne expansão monetária desordenada e restringe a contração da base, mas não substitui sozinho variáveis macroeconômicas reais — como atividade real ($Y$), velocidade de circulação ($V$), crédito e confiança — em recessões ou choques agudos de liquidez (Fisher, 1933; Eichengreen & Temin, 2000; Goodhart, 1989).

---

## 2. Fundamentos Econômicos e Citações de Referência

### 2.1 Identidade Quantitativa da Moeda e Nível de Preços

* **Irving Fisher (1911)** estabelece a relação contábil e macroeconômica fundamental entre oferta monetária ($M$), velocidade de giro da moeda ($V$), nível geral de preços ($P$) e volume de transações/atividade real ($Y$):

$$M \cdot V = P \cdot Y$$

* **Aplicação no `sul_core`:** Alterações em $M$ interagem com $V$ e $Y$ sobre $P$. Em períodos de expansão com aumento de giro ou atividade, conter ou reduzir suavemente $M$ adiciona pressão de contenção sobre $P$; em períodos de queda de giro ($V$), a redução da queima relativa permite que a emissão contida amorteça o aperto monetário na base.

### 2.2 Regras Algorítmicas vs. Discricionariedade

* **Milton Friedman (1960, 1969)** defende regras monetárias claras, transparentes e previsíveis em vez de intervenções discricionárias sujeitas a defasagens e incerteza, analisando também como a taxa de variação monetária afeta a retenção de saldos líquidos e o poder de compra.
* **Aplicação no `sul_core`:** Todas as emissões, queimas e distribuições ocorrem segundo fórmulas determinísticas no protocolo, eliminando ajustes discricionários.

### 2.3 Dívida-Deflação, Piso de Contração e Padrão-Ouro nos Anos 1930

* **Irving Fisher (1933)** formula a teoria da *debt-deflation*, demonstrando como quedas generalizadas de preços elevam o ônus real de obrigações fixadas em termos nominais, deprimem margens, induzem liquidações e aprofundam depressões.
* **Barry Eichengreen, Peter Temin e Ben Bernanke (Bernanke & James, 1991; Eichengreen & Sachs, 1985; Eichengreen & Temin, 2000)** documentam empiricamente como a rigidez deflacionária sob o padrão-ouro nos anos 1930 — somada à retenção de liquidez (*hoarding*) e à contração monetária/bancária — agravou a Grande Depressão, e como o abandono da conversibilidade restritiva, a reavaliação monetária e a estabilização bancária e fiscal nos EUA (1933–1934) foram determinantes para interromper a deflação e iniciar a recuperação.
* **James Tobin (1972)** destaca a rigidez nominal descendente de salários e preços relativos, mostrando que pressões deflacionárias podem dificultar ajustes reais de preços relativos.
* **George Selgin (1997)** e **Robert E. Hall (1982, 1997)** investigam regras de oferta monetária e estabilização do poder de compra/nível de preços em economias em crescimento.
* **Aplicação no `sul_core`:** O protocolo impõe um **piso de contração líquida de $-0,5\%\text{ a.a.}$** (cota trimestral de **$-0,125\%$**) e canaliza excedentes de desconto para uma janela de **144 blocos**, evitando contração monetária irrestrita da base.

### 2.4 Limites de Uma Regra Base Monetária e Mecanismos Complementares

* **Walter Bagehot (1873)**, **Douglas W. Diamond & Philip H. Dybvig (1983)**, **Charles A. E. Goodhart (1989)** e **Olivier Blanchard (2006)** analisam o papel da elasticidade de liquidez em choques agudos, das instituições de liquidez e dos estabilizadores macroeconômicos e fiscais fora da emissão base.
* **Aplicação no `sul_core`:** Para choques reais de liquidez ou recessões, o protocolo reconhece a necessidade de camadas complementares (canais de pagamento/compensação em segunda camada, linhas de liquidez lastreadas, reservas/fundos de estabilização e contratos/instrumentos fiscais adequados), sem corromper a regra básica da camada monetária.

---

## 3. Regras Monetárias e Equações do Protocolo

### 3.1 Emissão Anual Modulada e Emissão Trimestral

* A taxa de emissão anual modulada ($r_{\text{mint, anual}}$) opera dentro do corredor de **$0,5\%$ a $2,0\%$ ao ano**, modulada por sinais de demanda/ocupação suavizados por média móvel.
* Dado o estoque/base monetária no início do trimestre ($M_{\text{início, trim}}$), a emissão trimestral ($E_{\text{mint, trim}}$) é:

$$E_{\text{mint, trim}} = M_{\text{início, trim}} \cdot \frac{r_{\text{mint, anual}}}{4}$$

### 3.2 Desconto por Transação e Teto Unitário

* Cada transação válida de valor $V_i$ aplica uma alíquota modulada $\tau_{\text{mod}} \in [0,05\%;\; 0,25\%]$, sujeita ao teto de **$0,25\text{ DNK}$ por transação**:

$$d_i = \min\big(\tau_{\text{mod}} \cdot V_i,\; 0,25\big)$$

* A soma dos descontos válidos acumulados no trimestre é:

$$D_{\text{trim}} = \sum_{i} d_i$$

### 3.3 Cota Trimestral de Contração, Orçamento de Queima e Pool de 144 Blocos

* O piso anual de contração líquida da base é **$-0,5\%\text{ a.a.}$**, o que corresponde a uma cota trimestral máxima de redução de **$0,125\%$** ($0,00125$) sobre a base inicial do trimestre:

$$\text{Cota}_{\text{defl, trim}} = 0,00125 \cdot M_{\text{início, trim}}$$

* O orçamento / teto trimestral de queima ($Q_{\text{max, trim}}$) é:

$$Q_{\text{max, trim}} = E_{\text{mint, trim}} + \big(0,00125 \cdot M_{\text{início, trim}}\big)$$

* A queima efetiva no trimestre ($Q_{\text{trim}}$), o excedente direcionado ao pool de 144 blocos ($\text{Pool}_{144, \text{trim}}$) e a variação líquida da base ($\Delta M_{\text{trim}}$) seguem:

$$Q_{\text{trim}} = \min(D_{\text{trim}},\; Q_{\text{max, trim}})$$

$$\text{Pool}_{144, \text{trim}} = \max\big(0,\; D_{\text{trim}} - Q_{\text{max, trim}}\big)$$

$$\Delta M_{\text{trim}} = E_{\text{mint, trim}} - Q_{\text{trim}}$$

$$M_{\text{fim, trim}} = M_{\text{início, trim}} + \Delta M_{\text{trim}}$$

---

## 4. Comportamento da Denax (DNK) em Diferentes Regimes e Escalas

A tabela abaixo demonstra como o kernel `sul_core` ajusta automaticamente a oferta de **Denax (DNK)** em resposta às variações na velocidade de giro ($V$) e na demanda transacional da rede:

| Cenário / Regime | Comportamento da Emissão ($E_{\text{mint}}$) vs. Descontos ($D_{\text{trim}}$) | Efeito na Base Monetária ($M$) de DNK e no Sistema |
| :--- | :--- | :--- |
| **Fase inicial / Baixa adoção** (0 a 5 carteiras ativas) | Mineração/validação opera no piso de emissão ($0,5\%\text{ a.a.}$); o volume de descontos $D_{\text{trim}}$ é zero ou residual ($D_{\text{trim}} \approx 0$). | A base $M$ cresce suavemente em $+0,5\%\text{ a.a.}$ ($+0,125\%\text{ ao trimestre}$), garantindo incentivos iniciais de segurança sem inflacionar o ativo. |
| **Crescimento orgânico / Equilíbrio** | O uso da rede eleva a taxa modulada para a faixa intermediária ($\approx 1,0\%\text{ a }1,5\%\text{ a.a.}$); os descontos acumulados $D_{\text{trim}}$ aproximam-se de $E_{\text{mint, trim}}$. | Neutralidade monetária: a queima compensa a emissão ($\Delta M_{\text{trim}} \approx 0$). A oferta de **DNK** acompanha a atividade real ($Y$) mantendo o poder de compra estável. |
| **Alta demanda / Aquecimento de giro ($V$)** | Emissão atinge o teto máximo ($2,0\%\text{ a.a.}$), mas o alto volume transacional faz $D_{\text{trim}}$ superar $E_{\text{mint, trim}}$ até o limite de $Q_{\text{max, trim}}$. | Contração controlada: a base $M$ encolhe até o piso rígido de **$-0,5\%\text{ a.a.}$** ($-0,125\%\text{ ao trimestre}$), absorvendo excesso de liquidez e contendo pressões inflacionárias. |
| **Pico extremo / Estresse de volume** | Os descontos acumulados ultrapassam o orçamento máximo de queima ($D_{\text{trim}} > Q_{\text{max, trim}}$). | A queima é travada no teto $Q_{\text{max, trim}}$ (evitando espiral de *debt-deflation*). O excedente ($\text{Pool}_{144, \text{trim}}$) é reciclado ao longo de **144 blocos** para remunerar a rede. |
| **Recessão / Retenção de liquidez (*Hoarding*)** | A velocidade de giro ($V$) despenca e as transações caem ($D_{\text{trim}} \to 0$). A emissão permanece ativa no piso ($0,5\%\text{ a.a.}$). | Amortecimento anticíclico: sem queima significativa, a emissão mínima injeta liquidez previsível na base, combatendo o aperto monetário sem intervenção discricionária. |

---

## 5. Diretrizes de Implementação em Rust (`MonetaryState` no `sul_core`)

Na arquitetura do **`sul_core`**, o estado monetário da **Denax (DNK)** deve ser representado em unidades atômicas inteiras (ex: `u128`, onde $1\text{ DNK} = 10^8\text{ unidades atômicas}$) para evitar erros de ponto flutuante (*floating-point drift*) no consenso entre os nós.

### 5.1 Estrutura de Dados (`MonetaryState`)

```rust
/// Representa o estado monetário trimestral da Denax (DNK) dentro do kernel `sul_core`.
/// Todos os valores monetários são armazenados em unidades atômicas (1 DNK = 100_000_000).
pub struct MonetaryState {
    /// Base monetária (M) registrada no bloco inicial do trimestre corrente.
    pub m_inicio_trim: u128,
    /// Base monetária (M) circulante atualizada em tempo real.
    pub m_atual: u128,
    /// Taxa de emissão anual modulada em pontos-base (50 bps = 0,5% a.a. até 200 bps = 2,0% a.a.).
    pub r_mint_anual_bps: u64,
    /// Emissão máxima calculada para o trimestre corrente (E_mint, trim).
    pub e_mint_trim: u128,
    /// Soma dos descontos transacionais válidos acumulados no trimestre (D_trim).
    pub d_acumulado_trim: u128,
    /// Teto máximo de queima permitido no trimestre (Q_max, trim).
    pub q_max_trim: u128,
    /// Saldo excedente retido para distribuição linear na janela de 144 blocos (Pool_144).
    pub pool_144_excedente: u128,
}
```

### 5.2 Regras de Execução e Invariantes do Kernel
1. **Aritmética Determinística:** Todo cálculo de porcentagem (`r_mint_anual_bps`, alíquota $\tau_{\text{mod}}$ entre `5` e `25` bps, e a cota de contração de `12.5` bps por trimestre) deve usar multiplicação inteira seguida de divisão (`checked_mul` / `checked_div`) com escala de $10^4$ ou $10^6$ para garantir determinismo absoluto entre diferentes arquiteturas de hardware.
2. **Teto Unitário por Transação:** O validador de transações do `sul_core` deve impor `d_i = min((valor_tx * tau_mod_bps) / 10_000, 25_000_000)` (equivalente a **$0,25\text{ DNK}$**), garantindo que transferências institucionais de alto valor não sejam penalizadas.
3. **Fechamento Trimestral:** Ao atingir o bloco de virada do trimestre, o kernel liquida `q_trim = min(d_acumulado_trim, q_max_trim)`, transfere qualquer diferença positiva para `pool_144_excedente`, recalcula `m_inicio_trim` e atualiza a média móvel de ocupação para definir o novo `r_mint_anual_bps`.


---

## 6. Referências Bibliográficas

* Bagehot, W. (1873). *Lombard Street: A Description of the Money Market*. London: Henry S. King & Co.
* Bernanke, B., & James, H. (1991). The Gold Standard, Deflation, and Financial Crisis in the Great Depression: An International Comparison. In R. G. Hubbard (Ed.), *Financial Markets and Financial Crises* (pp. 33–68). Chicago: University of Chicago Press / NBER.
* Blanchard, O. (2006). Monetary Policy; Six Lessons and an Open Question. *Bank of England Quarterly Bulletin*, Q4, 439–445.
* Bordo, M. D., Choudhri, E. U., & Schwartz, A. J. (1995). Could Stable Money Have Averted the Great Contraction? *Economic Inquiry*, 33(3), 484–505.
* Diamond, D. W., & Dybvig, P. H. (1983). Bank Runs, Deposit Insurance, and Liquidity. *Journal of Political Economy*, 91(3), 401–419.
* Eichengreen, B., & Sachs, J. (1985). Exchange Rates and Economic Recovery in the 1930s. *The Journal of Economic History*, 45(4), 925–946.
* Eichengreen, B., & Temin, P. (2000). The Gold Standard and the Great Depression. *Contemporary European History*, 9(2), 183–207.
* Fisher, I. (1911). *The Purchasing Power of Money: Its Determination and Relation to Credit, Interest and Crises*. New York: Macmillan.
* Fisher, I. (1920). *Stabilizing the Dollar*. New York: Macmillan.
* Fisher, I. (1933). The Debt-Deflation Theory of Great Depressions. *Econometrica*, 1(4), 337–357.
* Friedman, M. (1960). *A Program for Monetary Stability*. New York: Fordham University Press.
* Friedman, M. (1969). *The Optimum Quantity of Money and Other Essays*. Chicago: Aldine Publishing Company.
* Goodhart, C. A. E. (1989). *Money, Information and Uncertainty* (2nd ed.). Cambridge, MA: MIT Press.
* Hall, R. E. (1982). Explorations in the Gold Standard and Related Policies for Stabilizing the Price Level. In R. E. Hall (Ed.), *Inflation: Causes and Effects* (pp. 111–130). Chicago: University of Chicago Press / NBER.
* Hall, R. E. (1997). Irving Fisher's Self-Stabilizing Money. *American Economic Review (Papers and Proceedings)*, 87(2), 436–438.
* Selgin, G. (1997). *Less Than Zero: The Case for a Falling Price Level in a Growing Economy*. London: Institute of Economic Affairs.
* Tobin, J. (1972). Inflation and Unemployment. *American Economic Review*, 62(1), 1–18.
