# Projeto SUL — Arquitetura Monetária, Regras Algorítmicas e Fundamentos Econômicos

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

O **SUL** é um protocolo monetário algorítmico e descentralizado concebido para operar com **regras explícitas, previsíveis e verificáveis** na gestão da base monetária ($M$), buscando estabilidade monetária de longo prazo e contenção de extremos cíclicos sem depender de decisões discricionárias de autoridades monetárias (Friedman, 1960; Fisher, 1911).

Na teoria monetária e na arquitetura do protocolo, o **SUL** atua como uma **âncora de oferta monetária disciplinada e limitada por regras**: previne expansão monetária desordenada e restringe a contração da base, mas não substitui sozinho variáveis macroeconômicas reais — como atividade real ($Y$), velocidade de circulação ($V$), crédito e confiança — em recessões ou choques agudos de liquidez (Fisher, 1933; Eichengreen & Temin, 2000; Goodhart, 1989).

---

## 2. Fundamentos Econômicos e Citações de Referência

### 2.1 Identidade Quantitativa da Moeda e Nível de Preços

* **Irving Fisher (1911)** estabelece a relação contábil e macroeconômica fundamental entre oferta monetária ($M$), velocidade de giro da moeda ($V$), nível geral de preços ($P$) e volume de transações/atividade real ($Y$):

$$M \cdot V = P \cdot Y$$

* **Aplicação no SUL:** Alterações em $M$ interagem com $V$ e $Y$ sobre $P$. Em períodos de expansão com aumento de giro ou atividade, conter ou reduzir suavemente $M$ adiciona pressão de contenção sobre $P$; em períodos de queda de giro ($V$), a redução da queima relativa permite que a emissão contida amorteça o aperto monetário na base.

### 2.2 Regras Algorítmicas vs. Discricionariedade

* **Milton Friedman (1960, 1969)** defende regras monetárias claras, transparentes e previsíveis em vez de intervenções discricionárias sujeitas a defasagens e incerteza, analisando também como a taxa de variação monetária afeta a retenção de saldos líquidos e o poder de compra.
* **Aplicação no SUL:** Todas as emissões, queimas e distribuições ocorrem segundo fórmulas determinísticas no protocolo, eliminando ajustes discricionários.

### 2.3 Dívida-Deflação, Piso de Contração e Padrão-Ouro nos Anos 1930

* **Irving Fisher (1933)** formula a teoria da *debt-deflation*, demonstrando como quedas generalizadas de preços elevam o ônus real de obrigações fixadas em termos nominais, deprimem margens, induzem liquidações e aprofundam depressões.
* **Barry Eichengreen, Peter Temin e Ben Bernanke (Bernanke & James, 1991; Eichengreen & Sachs, 1985; Eichengreen & Temin, 2000)** documentam empiricamente como a rigidez deflacionária sob o padrão-ouro nos anos 1930 — somada à retenção de liquidez (*hoarding*) e à contração monetária/bancária — agravou a Grande Depressão, e como o abandono da conversibilidade restritiva, a reavaliação monetária e a estabilização bancária e fiscal nos EUA (1933–1934) foram determinantes para interromper a deflação e iniciar a recuperação.
* **James Tobin (1972)** destaca a rigidez nominal descendente de salários e preços relativos, mostrando que pressões deflacionárias podem dificultar ajustes reais de preços relativos.
* **George Selgin (1997)** e **Robert E. Hall (1982, 1997)** investigam regras de oferta monetária e estabilização do poder de compra/nível de preços em economias em crescimento.
* **Aplicação no SUL:** O protocolo impõe um **piso de contração líquida de $-0,5\%\text{ a.a.}$** (cota trimestral de **$-0,125\%$**) e canaliza excedentes de desconto para uma janela de **144 blocos**, evitando contração monetária irrestrita da base.

### 2.4 Limites de Uma Regra Base Monetária e Mecanismos Complementares

* **Walter Bagehot (1873)**, **Douglas W. Diamond & Philip H. Dybvig (1983)**, **Charles A. E. Goodhart (1989)** e **Olivier Blanchard (2006)** analisam o papel da elasticidade de liquidez em choques agudos, das instituições de liquidez e dos estabilizadores macroeconômicos e fiscais fora da emissão base.
* **Aplicação no SUL:** Para choques reais de liquidez ou recessões, o protocolo reconhece a necessidade de camadas complementares (canais de pagamento/compensação em segunda camada, linhas de liquidez lastreadas, reservas/fundos de estabilização e contratos/instrumentos fiscais adequados), sem corromper a regra básica da camada monetária.

---

## 3. Regras Monetárias e Equações do Protocolo

### 3.1 Emissão Anual Modulada e Emissão Trimestral

* A taxa de emissão anual modulada ($r_{\text{mint, anual}}$) opera dentro do corredor de **$0,5\%$ a $2,0\%$ ao ano**, modulada por sinais de demanda/ocupação suavizados por média móvel.
* Dado o estoque/base monetária no início do trimestre ($M_{\text{início, trim}}$), a emissão trimestral ($E_{\text{mint, trim}}$) é:

$$E_{\text{mint, trim}} = M_{\text{início, trim}} \cdot \frac{r_{\text{mint, anual}}}{4}$$

### 3.2 Desconto por Transação e Teto Unitário

* Cada transação válida de valor $V_i$ aplica uma alíquota modulada $\tau_{\text{mod}} \in [0,05\%;\; 0,25\%]$, sujeita ao teto de **$0,25\text{ SUL}$ por transação**:

$$d_i = \min\big(\tau_{\text{mod}} \cdot V_i,\; 0,25\big)$$

* A soma dos descontos válidos acumulados no trimestre é:

$$D_{\text{trim}} = \sum_{i} d_i$$

### 3.3 Cota Trimestral de Contração, Orçamento de Queima e Pool de 144 Blocos

* O piso anual de contração líquida da base é **$-0,5\%\text{ a.a.}$**, o que corresponde a uma cota trimestral máxima de redução de **$0,125\%$** ($0,00125$) sobre a base inicial do trimestre:

$$\text{Cota}_{\text{defl, trim}} = 0,00125 \cdot M_{\text{início, trim}}$$

* O orçamento / teto trimestral de queima ($Q_{\text{max, trim}}$) é:

$$Q_{\text{max, trim}} = E_{\text{mint, trim}} + \big(0,00125 \cdot M_{\text{início, trim}}\big)$$

* A queima efetiva no trimestre ($Q_{\text{trim}}$), o excedente direcionado ao *pool* de **144 blocos** ($\text{Pool}_{144, \text{trim}}$) e a variação líquida da base ($\Delta M_{\text{trim}}$) seguem:

$$Q_{\text{trim}} = \min(D_{\text{trim}},\; Q_{\text{max, trim}})$$

$$\text{Pool}_{144, \text{trim}} = \max\big(0,\; D_{\text{trim}} - Q_{\text{max, trim}}\big)$$

$$\Delta M_{\text{trim}} = E_{\text{mint, trim}} - Q_{\text{trim}}$$

$$M_{\text{fim, trim}} = M_{\text{início, trim}} + \Delta M_{\text{trim}}$$

---

## 4. Comportamento em Diferentes Regimes e Escalas

| Cenário / Regime | Comportamento Típico da Emissão vs. Descontos | Efeito na Base Monetária ($M$) e no Sistema |
| :--- | :--- | :--- |
| **Fase inicial / 0 a 5 carteiras** | Mineração segue produzindo blocos e emitindo; $D_{\text{trim}}$ é zero ou muito baixo ($D_{\text{trim}} < E_{\text{mint, trim}}$). | Base **expande** pela emissão líquida; *pool* de 144 blocos fica zerado; atenção a *wash trading* e concentração de *hash*. |
| **Expansão forte / *boom* com alto giro** | $D_{\text{trim}}$ cresce e pode superar $Q_{\text{max, trim}}$. | Contração da base **travada em $-0,125\%$ no trimestre** ($\approx -0,5\%\text{ a.a.}$); excedente vai ao *pool* de 144 blocos; base nunca zera. |
| **Queda brusca de transações / retração** | Ocupação/demanda cai, puxando $r_{\text{mint, anual}}$ para o piso ($0,5\%\text{ a.a.}$) e reduzindo $D_{\text{trim}}$ abaixo de $E_{\text{mint, trim}}$. | Base **volta a expandir moderadamente**, atenuando contração mecânica da base monetária, mas sem substituir recuperação real de $Y$, $V$ e crédito. |
| **Adoção estável de longo prazo com baixo giro** | $D_{\text{trim}}$ permanece menor que $E_{\text{mint, trim}}$ (que escala com $M$). | Queima **apenas ameniza** a expansão; base continua crescendo em ritmo reduzido até que $D_{\text{trim}} \ge E_{\text{mint, trim}}$. |
| **Escala maior (ex: $\ge 1.000.000\text{ SUL}$)** | $E_{\text{mint, trim}}$ e $Q_{\text{max, trim}}$ escalam proporcionalmente a $M$. | Exige volume absoluto maior de transações/descontos para superar a emissão; reduz impacto de picos artificiais pequenos. |

---

## 5. Diretrizes de Implementação em Rust (`MonetaryState`)

* **Campos essenciais do estado monetário:**
  * `m_quarter_start`: estoque da base no início do trimestre;
  * `quarter_minted`: total emitido no trimestre até o bloco atual;
  * `quarter_burned`: total queimado no trimestre até o bloco atual;
  * `quarter_burn_budget`: teto trimestral de queima ($Q_{\text{max, trim}}$);
  * `pool_144_balance`: saldo acumulado para distribuição na janela de 144 blocos;
  * acumuladores de média móvel para sinais de demanda e ocupação.
* **Médias móveis:** Aplicar médias móveis nos sinais de ocupação/demanda para suavizar transições entre trimestres e reduzir sensibilidade a oscilações pontuais ou tentativas de *boom* artificial.
* **Proteção contra *spam* e *wash trading*:** Combinar *client-side micro-PoW*, teto de **$0,25\text{ SUL/tx}$**, orçamento trimestral de queima e médias móveis.
* **Aritmética segura:** Utilizar operações verificadas ou saturadas (`checked_*` / `saturating_*`) e escalonamento de ponto fixo compatível com o consenso para evitar *overflow*, *underflow*, erros de arredondamento ou divisões por zero em bases reduzidas ou períodos sem transações.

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