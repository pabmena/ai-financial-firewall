# AI Financial Firewall

**Compromise-Resilient Enterprise Treasury Protocol on Cardano**  
*Cardano DevX Hackathon 2026 — Individual Submission*

> *AI detects behavioral risk. Cardano Plutus V3 enforces financial boundaries. Quality Engineering verifies both.*

---

## 1. Project Overview & Participant

- **Project Name:** AI Financial Firewall (`C11 V4`)
- **Solo Participant:** Pablo Ariel Menardi (`@pabmena`)
- **Competition:** Cardano DevX Hackathon 2026
- **Public Repository:** `https://github.com/pabmena/ai-financial-firewall` (`master`)
- **Mandatory First Commit (`cardano-init`):** `5113cf7cf8dbda8f0d95b4430e858b47020b8806`
- **Certified Blueprint SHA-256 (`blueprint/plutus.json`):** `ad263eeba6555bcc3d782627539f30a81d6d40a6e69c32c4fa6a2cb07427ebe3`
- **Competition Pitch Deck (13 Slides, English):** [`pitch/AI_Financial_Firewall_Pitch.pdf`](pitch/AI_Financial_Firewall_Pitch.pdf)
- **Public Verification & Release Evidence:** [`docs/RELEASE_EVIDENCE.md`](docs/RELEASE_EVIDENCE.md)

> **Honest Scope & Status Notice:** This project is a **Cardano Preprod & local Yaci DevKit hackathon MVP**. All automated, adversarial, fuzzing, and Preprod verification results validate protocol invariants and application controls against our defined test suites; they do **not** constitute an independent third-party security audit, absolute security, commercial custody, or Cardano Mainnet certification. Mainnet is strictly blocked across all layers.

---

## 2. Problem Statement

On-chain treasuries (DAOs, DeFi protocols, fintech operations, and emerging agentic AI payment workflows) face concentrated single-point-of-failure exposure when operational spending relies on an unrestricted hot key: if that operational key, backend automation pipeline, or AI agent with spending access is compromised, a single-key operational wallet without on-chain epoch spend caps can expose the entire balance controlled by that key in a single unauthorized transaction. Off-chain spend limits inside web backends or LLM guardrails can be bypassed whenever the API, frontend, or AI model is compromised.

---

## 3. Solution

**AI Financial Firewall** separates **hard on-chain financial enforcement** from **read-only advisory risk intelligence**:

1. **Cardano Plutus V3 Enforcement (Source of Truth):** Treasury capital resides inside an Aiken Plutus V3 multivalidator authenticated by a one-shot State NFT (`policyId === scriptHash`) and bound to an authenticated `ContractsLibrary` `Settings` circuit breaker. Ordinary outflows are capped cumulatively per Authorization Epoch by a **Maximum Authorized Outflow Budget (MAOB)**.
2. **Four Cryptographically Independent Authorities:** `Operator`, `Renewal Authority`, `Recovery Authority`, and `Settings Authority` separate daily disbursements, budget replenishment, emergency pause, and fixed-destination terminal recovery.
3. **Decoupled Advisory AI Risk Sentinel (Zero Financial Authority):** A read-only dual-layer risk engine combines deterministic `BigInt` behavioral scoring (**Layer A**) with optional local open-weights LLM contextual analysis (**Layer B**, `Qwen2.5-1.5B-Instruct-Q4_K_M` via `llama.cpp` on loopback, USD 0). Layer B runs asynchronously so inference latency never blocks financial preflight or emergency recovery, enforces semantic factual grounding against deterministic facts, suppresses prompt-injection echoes, and **never** signs transactions, modifies MAOB, or overrides Cardano validators.

---

## 4. Architecture

```text
+-------------------------------------------------------------------------+
| React + TypeScript Enterprise Treasury Console (Vite, :5173)            |
| - Live Preprod Overview & Exposure Simulator (Read-Only, Zero Keys)     |
| - CIP-30 Wallet Adapter (Lace-prioritized) & UTxO Reconciliation        |
| - Pre-Signature Review Modal (Deterministic Facts + Async AI Status)    |
+------------------------------------+------------------------------------+
                                     | Local HTTP (Allowlisted API)
+------------------------------------v------------------------------------+
| Hardened Local Node.js BFF (Express, :4310, Server-Side Secrets Only)   |
| - Atomic Single-Instance PreflightSessionStore & Lock Reconciliation    |
| - Strict CIP-30 Witness-Set Assembly & Pre-Submission CBOR Verification |
| - Server-Side Evidence Provenance Reconstruction & Demo Vault Guard     |
| - AI Risk Sentinel: Layer A (BigInt 16-Signal) + Async Layer B Adapter  |
+------------------+----------------------------------+-------------------+
                   |                                  | Loopback / HTTPS Allowlist
     +-------------v--------------+        +----------v------------------+
     | Cardano Ledger Providers   |        | Optional Advisory AI        |
     | - Koios Preprod (primary)  |        | - llama.cpp (default, $0)   |
     | - Blockfrost Preprod (opt) |        | - Ollama / Gemini / Groq    |
     | - Yaci DevKit (local)      |        | - none (Deterministic Only) |
     +-------------+--------------+        +-----------------------------+
                   |
     +-------------v-----------------------------------------------------+
     | On-Chain Cardano Plutus V3 Multivalidator (Aiken + ContractsLib)  |
     | - financial_firewall.ak (One-Shot State NFT + Inline VaultDatum)  |
     | - ContractsLibrary Settings (Pause/Unpause Reference Input)       |
     +-------------------------------------------------------------------+
```

---

## 5. Financial Guarantees, MAOB Semantics & Authorities

### Core Invariants (`INV01`–`INV10`)
Full formal specifications live in [`spec/financial-invariants.md`](spec/financial-invariants.md) and [`spec/financial-firewall.md`](spec/financial-firewall.md):

- **State Continuity (`INV01`):** One-shot State NFT (`policyId === scriptHash`) minted once at initialization, carried across every non-terminal transition, and burned (`-1`) only on terminal `Recover`.
- **Cumulative MAOB Cap (`INV02` / `INV03`):** Every ordinary `Spend` reduces `remaining_budget` monotonically by the exact net debit; spending 1 lovelace above `remaining_budget` or with `remaining_budget = 0` fails Plutus V3 validation.
- **Non-Regenerating Deposits (`INV04`):** `Deposit` increases vault capital strictly without increasing `remaining_budget`, preventing deposit-cycling attacks.
- **Monotonic Authorization Epoch (`INV05`):** Only `Renewal Authority` can execute `RenewBudget`, incrementing `epoch` by `+1` and setting a fresh authorized epoch MAOB.
- **Immutable Authorities & Fixed Recovery Destination (`INV06` / `INV07`):** Ordinary transitions cannot alter authority key hashes or the fixed recovery destination embedded in `VaultDatum`.
- **Authenticated Circuit Breaker (`INV08`):** Ordinary `Spend` references the authenticated `ContractsLibrary` `Settings` UTxO and fails whenever `pause_protocol = true`. Pause state transitions follow `ContractsLibrary`'s two-step on-chain `Propose + Apply` protocol enforcing the configured contractual `applyDelayMs` timelock (`0 ms` on our Preprod test deployment for verification; configurable to non-zero timelocks on new instances).
- **Independent Emergency Recovery (`INV09`):** `Recovery Authority` can execute terminal `Recover` to the fixed destination **even when `MAOB = 0` AND `Settings.paused = true`**, independent of AI availability.
- **Advisory AI Non-Authority (`INV10`):** AI Risk Sentinel is strictly read-only and has zero signing, submission, budget, or override capability.

### Four Independent Authorities

| Authority | Capabilities | Cannot Perform |
| --- | --- | --- |
| **Operator** | Ordinary `Spend` within remaining epoch MAOB while `Settings.paused = false` | Exceed MAOB, self-renew budget, modify roles/destination, bypass pause, execute recovery |
| **Renewal Authority** | `RenewBudget` (increments epoch `+1`, sets new epoch MAOB) | Ordinary spend, alter roles/destination, pause protocol, execute recovery |
| **Recovery Authority** | Terminal `Recover` (burns State NFT, sweeps vault capital exclusively to fixed recovery destination, even if `MAOB = 0` and `paused = true`) | Redirect recovery destination, alter MAOB, unpause Settings |
| **Settings Authority** | `ContractsLibrary` `Settings` two-step `Propose + Apply` `pause_protocol` toggle (subject to configured `applyDelayMs` timelock) | Spend vault capital, renew MAOB, redirect recovery |

---

## 6. Threat Model & Security Assumptions

Detailed STRIDE analysis and compromise matrices are documented in [`spec/threat-model.md`](spec/threat-model.md):

- **Single-Authority Compromise Containment:** Compromising the **Operator** key, frontend, BFF, or AI model caps economic loss strictly to the **remaining epoch MAOB** (e.g., 10% of treasury), while `capital - MAOB` (e.g., 90%) remains mathematically protected on-chain until independent `Settings Authority` pauses and `Recovery Authority` sweeps funds to the fixed destination.
- **Multi-Authority Compromise Boundary:** Simultaneous compromise of multiple independent authorities (e.g., `Operator` + `Renewal Authority` repeatedly renewing MAOB, or compromise of the fixed recovery destination's own keys) breaks single-authority isolation. Authority keys must be provisioned on separate custody boundaries in any real deployment.
- **AI Threat Containment:** Prompt injection (direct, indirect, multilingual), model hallucination, provider outages, and HTTP 429/5xx failures cannot expand MAOB, forge provenance, or enable a blocked operation. Deterministic financial facts (current vs. projected capital/MAOB, unexecuted preflight stage) are rendered directly from server-verified data, and LLM explanations failing semantic grounding or echoing malicious memo directives are suppressed (`INVALID_AI_RESPONSE` / `AI_UNTRUSTED_OUTPUT`).

---

## 7. Prerequisites & Clean Installation

### System Prerequisites
- **Node.js** `>= 22` (`v22.23.5` certified) and **npm** (`10.9.9` certified)
- **Aiken** `v1.1.24` (`v1.1.24+bacbeb3` certified) for on-chain builds and unit tests
- **just** (`1.59.0` certified) for top-level orchestration
- **Yaci DevKit** (`0.12.0` certified, optional for `just test` local Devnet E2E)
- Free-tier [Koios](https://koios.rest/) Preprod API token or [Blockfrost](https://blockfrost.io/) Preprod project ID for live Preprod reads (USD 0)

### Clean Installation

```bash
git clone https://github.com/pabmena/ai-financial-firewall.git
cd ai-financial-firewall
just build
```

---

## 8. Quick Start — Running the Frontend Console (`just frontend`)

Jurors can inspect the live Cardano Preprod Demo Vault, test the Financial Exposure Simulator, inspect the 4 authorities, verify public manifests, and review the full Certification Vault audit ledger **in Read-Only mode without private keys or funds**.

### Step 1 — Configure Server-Side Environment (`.env`)

```bash
cp frontend/.env.example frontend/.env
```

Edit `frontend/.env` with your free-tier Preprod provider key (**never commit `.env` or expose keys in `VITE_*`**):

```env
CARDANO_NETWORK=preprod       # preprod | devnet (mainnet and preview are rejected)
CARDANO_PROVIDER=koios        # koios | blockfrost | yaci
KOIOS_API_TOKEN=<your_free_koios_preprod_token>
# Optional Blockfrost Preprod alternative:
# CARDANO_PROVIDER=blockfrost
# BLOCKFROST_PROJECT_ID=preprod<your_project_id>

# Advisory AI Risk Sentinel (USD 0 — strictly server-side, zero financial authority)
AI_PROVIDER=llama_cpp         # llama_cpp | ollama | gemini | openai_compatible | none
AI_MODEL=qwen2.5-1.5b-instruct-q4_k_m
AI_BASE_URL=http://127.0.0.1:8088/v1
AI_API_KEY=
AI_REQUEST_TIMEOUT_MS=18000
```

### Step 2 — Launch with One Command

```bash
just frontend
```

Open **`http://127.0.0.1:5173`** in your browser:
- **Overview:** Live Preprod Demo Vault (`1,000 tADA` capital, `100 tADA` MAOB, Epoch 1, `Settings paused = false`) and interactive **Financial Exposure Simulator**.
- **AI Risk Sentinel:** Live read-only advisory check plus 4 labeled synthetic demonstration scenarios (`SCENARIO_A`–`SCENARIO_D`).
- **Policies & Audit:** 4 authorities, `ContractsLibrary` `Settings`, public manifests, and the 9-step Certification Vault reconciliation (`1,000 + 50 - 100 - 80 - 870 = 0 tADA`).
- **Business Overview:** Commercial model hypothesis, target segments, and implemented capabilities.
- **Optional Wallet Connection:** Connect **Lace** (Preprod) to test role resolution or create your own independent Preprod vault using your own Preprod tADA and dedicated pure-ADA collateral (`>= 5 tADA`). The public Demo Vault and public Settings are protected server-side as read-only.

---

## 9. Local AI Setup, Optional Cloud Providers & Deterministic Fallback

### Local Open-Weights AI (Default, USD 0, Zero API Key — Live Certified)

Model weights (~1.12 GB) and runtime binaries are **never committed** to GitHub. A reproducible isolated installer is provided at [`frontend/scripts/setup-local-ai.sh`](frontend/scripts/setup-local-ai.sh):

- **Certified Runtime:** `llama.cpp` release **`b13146`** (commit `ade310008`, official GitHub release archive verified by SHA-256 `804a500dba2cd0096970128fa826a8ba9b60c614ec190407d6ca520183aa9dda`)
- **Certified Model:** `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` (Apache-2.0, Hugging Face official mirror, SHA-256 `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`)
- **Loopback Binding:** Runs strictly on `http://127.0.0.1:8088` (no external network exposure).

```bash
bash frontend/scripts/setup-local-ai.sh install       # Downloads & verifies llama.cpp b13146 + Qwen2.5-1.5B outside repo
bash frontend/scripts/setup-local-ai.sh start-daemon  # Starts loopback llama-server on 127.0.0.1:8088
bash frontend/scripts/setup-local-ai.sh smoke         # Health check + deterministic JSON smoke inference
bash frontend/scripts/setup-local-ai.sh stop          # Clean shutdown
```

### Optional Cloud Free-Tier Providers (Code-Tested Adapters)
If you prefer not to run local weights, `frontend/.env` supports free-tier HTTPS allowlisted endpoints (strictly server-side, zero paid keys required):
- **Google Gemini API Free Tier:** `AI_PROVIDER=gemini`, `AI_MODEL=gemini-3.5-flash-lite`, `AI_API_KEY=<free_key>`
- **Groq / OpenRouter OpenAI-Compatible Free Tier:** `AI_PROVIDER=openai_compatible`, `AI_BASE_URL=https://api.groq.com/openai/v1`, `AI_MODEL=llama-3.1-8b-instant`, `AI_API_KEY=<free_key>`
- **Ollama Local:** `AI_PROVIDER=ollama`, `AI_MODEL=qwen2.5:1.5b`, `AI_BASE_URL=http://127.0.0.1:11434`

> *Disclosure:* Local `llama_cpp` (`Qwen2.5-1.5B-Instruct-Q4_K_M`) is **live-certified** across adversarial and demo inference suites. Cloud adapters (`gemini`, `openai_compatible`) and `ollama` are **code- and unit-tested** (including HTTP 429, timeout, SSRF, and schema validation) rather than live-certified against third-party cloud endpoints.

### Deterministic Fallback (`DETERMINISTIC_ONLY`)
Set `AI_PROVIDER=none` (or leave `llama-server` stopped). The console continues operating transparently with **Layer A deterministic BigInt risk scoring** and full **Cardano Plutus V3 enforcement**; emergency `Recover` never blocks on AI availability.

---

## 10. Verified Cardano Preprod Deployments (`network_magic = 1`)

Machine-verifiable public manifests live in [`deployments/preprod/`](deployments/preprod/) and can be independently verified against live Preprod without private keys via:

```bash
cd off-chain && npx tsx scripts/verify-preprod-manifests.ts
```

| Instance | Status | Policy ID / Script Hash | Script Address (Preprod) | Initialization TXID |
| --- | --- | --- | --- | --- |
| **ContractsLibrary `Settings`** | `ACTIVE` (`paused=false`) | `c9aae63de00e7cb5fb66ac84dff71c4be021461f1f0e5e2b0163200c` | `addr_test1wry64e3auq88ed0mv6kgfhlhr397qg2xru0suh3tq93jqrqxcxe2e` | [`bc640e5e...e39a57ee`](https://preprod.cardanoscan.io/transaction/bc640e5ef43faefe8fb2fe4d46596a509e021498bbe20de43614fb6be39a57ee) |
| **Demo Vault** (`1,000 tADA / 100 tADA MAOB`) | **`ACTIVE`** | `a209eb7629301efdc7dea49dd9d02e6c7e7824dec23c13b14d986bd9` | `addr_test1wz3qn6mk9ycpalw8m6jfmkws9ek8u7pymmprcya3fkvxhkg2f75le` | [`84cbc2f8...b18c3f3c`](https://preprod.cardanoscan.io/transaction/84cbc2f8bfc0ebccb7261c2623c20fef369f610539df36595048a112b18c3f3c) |
| **Certification Vault** (Full E2E + Terminal Recover) | `CLOSED` (NFT burned) | `b872366022694ae890d4b717783cccc1e4b0afc733d38292ddc1e704` | `addr_test1wzu8ydnqyf5546ys6jm3w7puenq7fv90cuea8q5jmhq7wpqf9s5gh` | [`57df72ca...a926d263`](https://preprod.cardanoscan.io/transaction/57df72cad15e6e1ff78d389c873bb4aac5276bed97431059c2e9e6b8a926d263) |

### Representative Verified Preprod Transactions (`Certification Vault`)
- **Epoch 1 (`100 tADA` MAOB):** Spend `40 tADA` ([`475bc3b3...`](https://preprod.cardanoscan.io/transaction/475bc3b334ed620e0cefbffe6f9bb6d2a2f0f54c347f579db3bc70bff0c84efa)), Spend `35 tADA` ([`da2118bf...`](https://preprod.cardanoscan.io/transaction/da2118bfdb854548d990b9ca1107cf1a7c83aafdb16c1b4ea830d0d57f4e2350)), Spend `25 tADA` exact ([`1ab21c00...`](https://preprod.cardanoscan.io/transaction/1ab21c00da8a9ecda94c0811a291882931e5d4ad91b3ca6687f35bfc0cbd5d98)), Deposit `+50 tADA` with MAOB unchanged at `0` ([`29b655d9...`](https://preprod.cardanoscan.io/transaction/29b655d99fa4e9adc8e75c95b967046810bc28142fea37c3d45b0e510dba4ba7)).
- **Epoch 2 (`80 tADA` MAOB):** Independent RenewBudget ([`1e2a3140...`](https://preprod.cardanoscan.io/transaction/1e2a314018742844867f45ffdaf0748128e931615ec6243fa43811fdfe83c69a)), Spend `20 tADA` ([`9255a3bd...`](https://preprod.cardanoscan.io/transaction/9255a3bde17d34066647a7ee0ecb55145d52f8aa9e43edceac8b88ec03828cfc)), Settings pause applied ([`d19dcea0...`](https://preprod.cardanoscan.io/transaction/d19dcea07d7916c51613df0afdf61f25242797113f331163ec8dd3ad0418ae3b)) & unpaused ([`f0173e3c...`](https://preprod.cardanoscan.io/transaction/f0173e3c900f9d903cff95b61e141adeaf191e1173cd6d01e9eaa9fd362492da)), Spend `60 tADA` exhausting MAOB ([`24f15cb8...`](https://preprod.cardanoscan.io/transaction/24f15cb8c37b9c1d2e93aaadfa6fc0c88dfccaa8213d66ebebd7f408a02bc2b0)).
- **Terminal Recovery (`870 tADA` while `MAOB = 0` AND `Settings.paused = true`) + State NFT Burn:** [`2417f771...42499717`](https://preprod.cardanoscan.io/transaction/2417f7716291d53b1a877aff49bb11a3f772277defa1a4162fe9f67d42499717), followed by Settings reactivation ([`b358efce...`](https://preprod.cardanoscan.io/transaction/b358efce46f95a397d504ce2331c9787a198f3f509f741f43e759dd0c7ffc7f0)) for the Demo Vault.

---

## 11. Verification, Adversarial Evidence & Test Commands

### Commands Reference

```bash
just build           # Compile Aiken Plutus V3 blueprint + MeshJS off-chain library
just test            # Full regression: Aiken (65 tests: 53 unit + 12 property, 1,253 checks) + MeshJS & Yaci DevKit E2E (26)
just frontend-build  # Strict TypeScript check + Vite production build
just frontend-test   # Frontend Vitest suite (57 unit, concurrency, provenance, grounding & reconciliation tests)
just frontend-e2e    # Playwright browser E2E, visual verification & WCAG 2.2 AA axe-core audit (5 tests)
just frontend        # Launch local BFF (:4310) + Enterprise Treasury Console (:5173)
just clean           # Remove regenerable build artifacts
```

### Summary of Internal QA & Adversarial Verification
See [`docs/RELEASE_EVIDENCE.md`](docs/RELEASE_EVIDENCE.md) for the complete public evidence ledger (overlapping suites are reported separately and never summed as unique cases):

- **On-Chain Aiken Suite (`on-chain/`):** **65 passing tests** (`53` deterministic unit tests [46 `financial_firewall` + 7 scaffold] + `12` property-based tests), executing **`1,253` checks** in standard regression. In our deep adversarial RUN009 cycle (preserved by identical blueprint SHA-256), the 12 property tests ran at 1,000 iterations each (`12,000` generative checks, seed `202609001`, 0 counterexamples) and **5/5 targeted security mutants** were killed in isolated copies without modifying certified validators.
- **Off-Chain & Devnet Integration (`just test`):** **26 passing tests** across 7 files including full local Yaci DevKit E2E lifecycle (`firewall.integration.test.ts` and `contract.integration.test.ts`).
- **Preprod Financial Reconciliation:** 28 live Preprod transactions across Certification Vault, Settings, and Demo Vault reconciled to **0 lovelace discrepancy** (`9,991.751368 tADA` accounted capital + `8.248632 tADA` cumulative historical network fees).
- **Transaction Integrity & Concurrency:** Strict CIP-30 witness-set assembly, 28-byte required-signer verification, atomic single-instance lock store tested under 20 parallel submissions × 5 rounds (`<= 1` submission allowed per round), and conservative provider-ambiguity reconciliation (`HTTP 429`/`503`/timeout/`IN_FLIGHT` never falsely marked `REJECTED`).
- **AI Security & Grounding:** Decoupled async Layer B execution, semantic field-to-amount grounding guard (rejecting swapped amounts, projected-as-current claims, and preflight-as-executed errors), malicious memo-echo suppression (`AI_UNTRUSTED_OUTPUT`), and prompt-injection tests across direct/indirect/multilingual payloads.

---

## 12. Business Model V1.0 (Commercial Hypothesis — Not Realized Revenue)

> **Important Framing:** The figures below represent an **initial commercial hypothesis** prepared for the Business Phase pitch — **not** realized revenue, active commercial contracts, or deployed billing infrastructure. Future commercial features (multi-tenant SaaS, enterprise SSO, SLA hosting) are planned roadmap items and are **not** implemented in this hackathon MVP.

### Strategic Ecosystem Alignment
Cardano ecosystem readiness assessments — including the **AlphaGrowth Cardano DeFi Ecosystem Audit** (September 2026, Cardano PRIME initiative, baseline score 51.3/100) — highlight institutional liquidity bottlenecks around multisig/programmable treasury controls, emerging AI & agentic DeFi workflows, and runtime threat detection. AI Financial Firewall directly addresses this infrastructure gap with a **non-custodial, zero-fund-fee SaaS control plane**.

### Target Segments
1. **Cardano DeFi Protocols** managing operational liquidity, incentives, and automated keeper wallets.
2. **DAOs** disbursing working-group grants and recurring budgets under bounded epoch exposure.
3. **Web3 Treasury Teams** operating automated payment pipelines or AI agents with spending authority.

### Proposed Pricing & Hypothetical Unit Economics (Non-Custodial · Zero % Fund Fees)

| Plan | Proposed Price / Month | Hypothetical Mix | Estimated Variable Cost / Org | Target Profile |
| --- | --- | --- | --- | --- |
| **Team** | **USD 99** | 70% | USD 25 | Early-stage DAOs & small protocol treasuries |
| **Professional** | **USD 299** | 25% | USD 70 | Active DeFi protocols & automated treasury operations |
| **Enterprise** | **from USD 999** | 5% | USD 250 | High-TVL protocols, dedicated support & custom policies |

- **Blended ARPA:** `0.70 × $99 + 0.25 × $299 + 0.05 × $999` = **USD 194.00 / month**
- **Average Variable Cost:** `0.70 × $25 + 0.25 × $70 + 0.05 × $250` = **USD 47.50 / month**
- **Unit Contribution:** **USD 146.50 / month** (**75.5%** contribution margin)
- **Fixed Monthly Cost Assumption:** **USD 3,000 / month**
- **Break-Even Point:** **21 paying organizations** (`21 × $146.50 = $3,076.50 > $3,000`)
- **40-Organization Scenario (Hypothetical):**
  - **MRR:** **USD 7,760 / month**
  - **Equivalent ARR:** **USD 93,120 / year**
  - **Hypothetical Monthly Operating Result:** `$7,760 - (40 × $47.50) - $3,000` = **USD 2,860 / month**
- **Custody & Fee Policy:** Strictly **non-custodial** with **zero mandatory percentage fees on treasury funds**.

---

## 13. Known Limitations & Residual Risks

1. **Testnet MVP Only:** Not independently audited by a third-party security firm and not certified for Cardano Mainnet.
2. **Manual Real Chrome Lace Extension Test (`FC029`) & Stale UTxO Observation:** Interactive rejection inside a live Chrome Lace popup requires a human wallet operator and remains explicitly tracked as `NOT RUN` (automated CIP-30 witness/reconciliation flows are verified via controlled test doubles and Devnet; the public Demo Vault is never targeted for signing). During Preprod testing (`RUN006-OBS-LACE-001`), our UTxO reconciler blocked stale already-spent UTxOs reported by Lace CIP-30; another Cardano DevX Hackathon 2026 participant independently documented a similar observation of previously consumed UTxOs reported by Lace CIP-30 during consecutive Preprod operations ([`annatchijova/rift` `spec/rift.md#L398-L409`](https://github.com/annatchijova/rift/blob/master/spec/rift.md#L398-L409)), noted strictly as factual external corroboration without asserting identical root cause.
3. **Single-Instance Local BFF Lock Store:** `PreflightSessionStore` provides atomic zero-`await` locking within a single local Node.js process; horizontal multi-instance deployments would require an external transactional lock store, while Cardano's eUTxO model provides final ledger linearity.
4. **Session-Scoped Behavioral Telemetry:** Vault risk history is stored in bounded process memory per BFF session (reset on restart) and is explicitly labeled as session-observed telemetry rather than a complete historical chain archive.
5. **LLM Non-Immunity:** Small open-weights models (`Qwen2.5-1.5B`) remain susceptible to novel prompt injections or semantic phrasing errors; security relies on deterministic Layer A + strict grounding suppression + **Cardano Plutus V3 enforcement**, never on LLM immunity.
6. **Pre-Release Upstream Dependency:** `@contracts-library/meshjs` is currently `0.2.0`, and `off-chain` carries 7 transitive development/SDK advisories inside `@meshsdk/core@2.0.1 -> @utxorpc/sdk -> undici` (0 CRITICAL, unreachable from our Koios/Blockfrost/Yaci runtime paths; `frontend` has 0/0 `npm audit` advisories).

---

## 14. Open-Source Components, Attribution & Licenses

Only new functionality developed during the Cardano DevX Hackathon 2026 (`on-chain/validators/financial_firewall.ak`, `on-chain/lib/financial_firewall/`, `off-chain/src/firewall/`, `frontend/`, `spec/`, `deployments/preprod/`) is original project work. Reused open-source foundations are explicitly attributed:

| Component | Role | License |
| --- | --- | --- |
| [`input-output-hk/cardano-init`](https://github.com/input-output-hk/cardano-init) (`v0.6.1`) | Official repository scaffold (first commit) | Apache-2.0 |
| [`input-output-hk/contracts-library`](https://github.com/input-output-hk/contracts-library) (`v0.1.0` / `@contracts-library/meshjs 0.2.0`) | On-chain `Settings` circuit breaker & authorization primitives | Apache-2.0 |
| [Aiken](https://aiken-lang.org/) (`v1.1.24`) & `aiken-lang/stdlib` (`v4.0.0`) | Plutus V3 smart contract compiler & standard library | Apache-2.0 |
| [MeshJS](https://meshjs.dev/) (`@meshsdk/core 2.0.1`, `@meshsdk/provider 1.9.2`) | Off-chain transaction builder & CST primitives | Apache-2.0 |
| [Yaci DevKit](https://devkit.yaci.xyz/) (`0.12.0`) | Local ephemeral Cardano Devnet for E2E & adversarial testing | Apache-2.0 |
| [`ggml-org/llama.cpp`](https://github.com/ggml-org/llama.cpp) (`b13146`) | Optional local loopback inference server (installed outside repo) | MIT |
| [`Qwen/Qwen2.5-1.5B-Instruct`](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct) (`Q4_K_M` GGUF) | Optional local open-weights advisory model (downloaded outside repo) | Apache-2.0 |
| React (`18.3.1`), Vite (`6.4.6`), Express (`4.21`), Vitest (`5.1.2`), Playwright (`1.50.1`), axe-core | Frontend UI, local BFF, and automated test tooling | MIT / Apache-2.0 / MPL-2.0 |

---

## 15. AI-Assisted Development Disclosure

AI coding and research assistants were used during development for scaffolding acceleration, test-case brainstorming, threat-model structuring, and documentation drafting. Every validator invariant, transaction builder, security fix, Preprod deployment, and verification suite was reviewed, compiled, executed, and validated directly against live Aiken, Yaci DevKit, Koios Preprod, and local `llama.cpp` runtimes by the solo participant (Pablo Ariel Menardi).

---

## 16. Repository Layout & Technical Specifications

```text
ai-financial-firewall/
├── Justfile                    # Top-level build, test, and frontend orchestration
├── on-chain/                   # Aiken Plutus V3 validators (financial_firewall + ContractsLibrary)
├── off-chain/                  # MeshJS v2 library (Koios/Blockfrost/Yaci, tx-assembly, collateral & BigInt guards)
├── frontend/                   # Enterprise Treasury Console (React + Vite + hardened BFF + AI Risk Sentinel)
├── devnet/                     # Local Yaci DevKit configuration & E2E integration tests
├── deployments/preprod/        # Public machine-verifiable Cardano Preprod manifests
├── docs/RELEASE_EVIDENCE.md    # Sanitized public verification & audit evidence for jurors
├── pitch/                      # Competition pitch deck PDF (13 slides, English)
├── blueprint/                  # Regenerable CIP-57 Plutus blueprint (plutus.json)
├── spec/                       # Architecture, financial invariants (INV01-INV10), threat model, ADRs
└── README.md
```

- [`spec/architecture.md`](spec/architecture.md) — Protocol & multivalidator architecture
- [`spec/financial-firewall.md`](spec/financial-firewall.md) — Datum, redeemers & transition rules
- [`spec/financial-invariants.md`](spec/financial-invariants.md) — Formal invariants (`INV01`–`INV10`)
- [`spec/threat-model.md`](spec/threat-model.md) — Threat model & single-authority compromise matrix
- [`spec/adr/`](spec/adr/) — Architecture Decision Records (`ADR-001`, `ADR-002`)
