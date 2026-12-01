# Denax (DNK) — Litepaper
**Moeda Algorítmica Quantitativa sobre o Kernel `sul_core`**  
*Versão 1.0 | Protocolo Monetário Descentralizado*

---

## 1. O Problema: Entre a Inflação Arbitrária e a Deflação Extrema

O sistema financeiro atual divide-se entre dois extremos monetários que falham em preservar o equilíbrio econômico no longo prazo:

1. **Moedas Fiduciárias (Dólar, Real, Euro):** Dependem de decisões discricionárias de bancos centrais. A expansão monetária imprevisível corrói o poder de compra e gera distorções cíclicas.
2. **Criptoativos de Oferta Rígida (Modelo Escassez Absoluta):** Embora eliminem a inflação arbitrária, impõem uma oferta inelástica. Em momentos de alta demanda, a rigidez incentiva o entesouramento (*hoarding*), reduz a velocidade de circulação e cria pressões deflacionárias que dificultam o uso da moeda como meio de troca cotidiano.

A **Denax (DNK)** nasce para resolver esse dilema por meio de uma **regra monetária algorítmica elástica**: previsível como um código, mas adaptável ao ritmo real da economia da rede.

---

## 2. Arquitetura: `sul_core` e Denax (`DNK`)

Para garantir rigor técnico, auditabilidade e clareza institucional, o ecossistema separa a camada de infraestrutura da unidade de conta:

* **`sul_core` (O Kernel):** É o motor de consenso e execução de estado desenvolvido em **Rust**. Ele processa as transações, calcula as médias móveis de ocupação da rede e aplica as regras monetárias de forma 100% determinística, sem intervenção humana.
* **Denax — Ticker `DNK` (A Moeda):** É o ativo monetário nativo que circula sobre o `sul_core`. O nome **Denax** une a raiz histórica do *denarius* romano (unidade de conta e medida) à variável matemática **X** (escala dinâmica). O ticker **`DNK`** homenageia a **constante *k* de Milton Friedman**, simbolizando o compromisso com um teto rígido de expansão monetária.

---

## 3. Pilares Econômicos

A política monetária da Denax traduz décadas de teoria monetária clássica e empírica em regras imutáveis de software:

* **Equação de Troca e Velocidade (Irving Fisher, 1911):** Baseada na identidade $M \cdot V = P \cdot Y$, a Denax ajusta sua oferta ($M$) de acordo com a velocidade de giro ($V$) e o volume transacional ($Y$) da rede, buscando estabilizar o poder de compra ($P$) sem congelar a liquidez.
* **Regras vs. Discricionariedade (Milton Friedman, 1960):** Todas as emissões e queimas de `DNK` seguem fórmulas públicas e verificáveis. O protocolo aplica uma versão adaptativa da *regra k-percent*, travando a expansão anual máxima em **2,0%**.
* **Proteção contra Dívida-Deflação (Fisher, 1933; Eichengreen & Temin, 2000):** Lições históricas da Grande Depressão mostram que contrações monetárias irrestritas asfixiam a atividade econômica. Por isso, a Denax impõe um **piso rígido de contração líquida de -0,5% ao ano**, impedindo que a base monetária encolha de forma destrutiva.

---

## 4. Como Funciona a Política Monetária da Denax

A oferta total de **DNK** é recalibrada automaticamente a cada trimestre pelo `sul_core`, operando dentro de um **corredor monetário fechado entre -0,5% e +2,0% ao ano**.

### 4.1 O Equilíbrio entre Emissão e Queima

[Uso Baixo / Recessão]                        [Uso Intenso / Aquecimento]
Emissão Mínima (+0,5% a.a.)                   Queima Transacional (até -0,5% a.a.)
◄─────────────────────────── [ EQUILÍBRIO ] ───────────────────────────►
Amortece aperto de liquidez                   Contém excesso de giro e inflação

1. **Emissão Modulada (+0,5% a +2,0% ao ano):** A rede emite novos `DNK` continuamente para remunerar a segurança e infraestrutura. A taxa flutua entre o piso de **0,5%** (em períodos de baixa atividade) e o teto absoluto de **2,0%** (em períodos de alta demanda), calibrada por médias móveis de ocupação dos blocos.
2. **Desconto Transacional com Teto Fixo:** Cada transação válida sofre um microdesconto modulado entre **0,05% e 0,25%**, limitado a um **teto nominal máximo de 0,25 DNK por transação**. Isso garante que transferências de alto valor permaneçam extremamente baratas, enquanto o fluxo cotidiano regula a oferta.
3. **Válvula de Segurança (Pool de 144 Blocos):** Se o volume de transações for tão alto que os descontos ultrapassem o limite trimestral de contração (-0,125% ao trimestre), a queima é imediatamente travada. Todo o excedente é direcionado para um **pool de 144 blocos**, reciclando a liquidez de volta para a operação da rede sem causar choque deflacionário.

---

## 5. Resumo Técnico dos Parâmetros (`DNK`)

| Métrica / Regra | Parâmetro no `sul_core` | Função no Ecossistema |
| :--- | :--- | :--- |
| **Ativo Nativo** | Denax (`DNK`) | Unidade de conta, meio de troca e reserva de valor algorítmica. |
| **Precisão Atômica** | $10^8$ (1 DNK = 100.000.000 unidades) | Aritmética inteira (`u128` em Rust) livre de erros de arredondamento. |
| **Corredor de Emissão** | **+0,5% a +2,0% a.a.** | Garante incentivos de rede com teto anti-inflacionário rígido. |
| **Piso de Contração** | **-0,5% a.a.** (-0,125% ao trimestre) | Protege a economia da rede contra espirais de *debt-deflation*. |
| **Taxa de Desconto** | **0,05% a 0,25%** (teto de **0,25 DNK**) | Drena liquidez proporcionalmente ao giro sem penalizar grandes volumes. |
| **Janela de Reciclagem** | **144 blocos** | Redistribui taxas excedentes quando o teto de queima é atingido. |

---

## 6. Documentação Técnica e Código-Fonte

A Denax é um projeto de código aberto (*open-source*) e verificável. Para explorar as provas matemáticas completas, as referências acadêmicas e a implementação da estrutura `MonetaryState` em Rust, consulte o Whitepaper técnico no repositório oficial:

* **Whitepaper Completo:** `Projeto SUL.md` (Arquitetura Monetária, Regras Algorítmicas e Fundamentos Econômicos)
* **Motor do Protocolo:** Repositório `sul_core`