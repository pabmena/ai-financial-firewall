# AI Financial Firewall

**Enterprise Treasury Protection — Compromise-Resilient Treasury Protocol** (Cardano DevX Hackathon 2026)

> *AI detects risk. Cardano enforces financial boundaries. Quality Engineering verifies both.*

## Project Identification

- **Project / Team Name:** AI Financial Firewall (`C11 V4`)
- **Participant (Individual):** Pablo Ariel Menardi (`@pabmena`)
- **Competition:** Cardano DevX Hackathon 2026
- **Repository:** `https://github.com/pabmena/ai-financial-firewall`

## Product Positioning & Objective

**AI Financial Firewall** is an on-chain treasury protection protocol on Cardano designed to limit economic exposure when operational keys, automated pipelines, or AI agents with spending capabilities are compromised.

Core on-chain guarantees enforced by Cardano Plutus V3 validators:
1. **Authenticated Treasury State:** One-shot State NFT (`policyId === scriptHash`) with strict inline datum continuation.
2. **Cumulative MAOB (Maximum Authorized Outflow Budget):** Cumulative ordinary net debit cap per Authorization Epoch.
3. **Non-Regenerating Deposits (`INV04`):** Adding capital never auto-restores or expands MAOB.
4. **Four Cryptographically Independent Authorities:** `Operator`, `Renewal Authority`, `Recovery Authority`, and `Settings Authority`.
5. **ContractsLibrary Circuit Breaker:** Authenticated `Settings` pause/unpause halting ordinary `Spend` on-chain without touching MAOB or blocking recovery.
6. **Independent Fixed-Destination Terminal Recovery (`INV09` / `OBS04`):** Operates even when `MAOB = 0` **and** `Settings.paused = true`, burning the State NFT (`-1`) and delivering vault capital exclusively to the immutable recovery destination.

## Current Status (Hackathon Testnet MVP — Preprod + Frontend Certified)

> **Scope Notice:** This repository is a **Cardano Preprod & local Yaci DevKit hackathon MVP**. QA certification validates protocol invariants and UX controls against defined test suites; it does **not** constitute an independent third-party Mainnet security audit, nor commercial production custody. Mainnet is strictly blocked across all layers.

- **Implemented & Verified:**
  - Official scaffold generated via `cardano-init v0.6.1` (`--on-chain aiken --off-chain meshjs --devnet yaci --contracts-library`); mandatory first commit (`5113cf7cf8dbda8f0d95b4430e858b47020b8806`) preserved untouched.
  - Formal specification, invariants (`INV01`–`INV10`), single-authority threat model, and ADRs under [`spec/`](spec/).
  - Aiken Plutus V3 multivalidator (`on-chain/validators/financial_firewall.ak`, unparameterized hash `7c6b614ed81db652e7e299d276aa974fcec4eeab88f0e5949a22dade`) + effective `ContractsLibrary` integration (`contracts_library/authorization` + `Settings`).
  - Browser-safe MeshJS v2 off-chain library (`off-chain/src/firewall/`): authenticated Koios Preprod (primary), Blockfrost Preprod (optional fallback), Yaci DevKit (local Devnet), strict network gate, pure-ADA collateral guard (`QA006-01`), BigInt-safe serialization (`QA006-02`), strict rejection classifier, transaction lifecycle manager, read-only `FirewallVaultService`, and public deployment manifest verifier.
  - **Live Cardano Preprod Deployments (`network_magic = 1`):** ContractsLibrary `Settings` (`ACTIVE`, `paused=false`), `Certification Vault` (`CLOSED`, 2 epochs + terminal recovery, `0 lovelace` discrepancy), and live `Demo Vault` (`ACTIVE`, `1,000 tADA / 100 tADA MAOB`).
  - **Enterprise Treasury Protection Console (`frontend/`):** React + strict TypeScript + Vite SPA paired with a hardened allowlisted local BFF keeping provider & AI credentials strictly server-side; live Preprod Overview, Financial Exposure Simulator, Lace-prioritized CIP-30 witness-set assembly & UTxO CBOR reconciliation (`QA007-01`/`QA007-05`), pre-submission CBOR integrity & server-side public Preprod protection (`QA007-02`), multi-instance Custom Vault lifecycle (`QA007-03`), real ContractsLibrary Settings Propose+Apply (`QA007-04`), Blockaid/BitGo-inspired Transaction Review & Lifecycle Monitor, On-Chain Audit Center, and Business Overview.
  - **AI Risk Sentinel (`frontend/server/risk/` — RUN008):** Dual-layer explainable financial risk intelligence strictly **advisory with zero financial authority** (`INV10`):
    - *Layer A (Deterministic Risk Engine):* 16 financial, behavioral, and state-integrity signals computed in pure `BigInt` integer arithmetic with anti-double-counting correlated groups and explicit `INSUFFICIENT_HISTORY` reporting.
    - *Layer B (Genuine AI Contextual Intelligence):* Configurable read-only LLM adapter supporting USD 0 local open-weights (`llama_cpp` with `Qwen2.5-1.5B-Instruct` Apache 2.0 or `ollama`), Google Gemini API Free Tier (`gemini`), allowlisted OpenAI-compatible Free Tiers (`openai_compatible`), or explicit `none` (`DETERMINISTIC_ONLY`). Includes prompt-injection neutralization, strict JSON Schema validation, anti-SSRF host allowlisting, anti-hallucination factual grounding verification, and unconditional Cardano protocol prevalence.
    - *Layer C & D Integration:* Pre-signature assessment bound to `preflightId`/`txHash`/`inputFingerprint` inside `TransactionReviewModal` and the interactive **AI Risk Sentinel Dashboard** (with 4 labeled demonstration scenarios and graceful degradation preserving independent recovery even when AI is offline).
- **Planned (Not Yet Implemented):**
  - **RUN009+:** Property-based fuzzing (`OBS06`), full primary negative evidence consolidation (`QA006-03`), hereditary `QA007.01` hardening items, manual Chrome Lace extension interactive decline verification (`FC029`), and final competition pitch & financial model.

---

## Juror Quick Start — Running the Frontend Console (`just frontend`)

Jurors can inspect the live Cardano Preprod Demo Vault, run the Financial Exposure Simulator, verify public manifests, and review the full Certification Vault audit ledger **in Read-only mode without any private wallet or private keys**.

### 1. Prerequisites
- Node.js `>= 22` (`v22.23.5` certified) and `npm`
- `just` (`1.59.0` certified)
- `aiken` (`v1.1.24` certified) for on-chain builds/tests
- Free-tier [Koios](https://koios.rest/) Preprod API token (or free [Blockfrost](https://blockfrost.io/) Preprod project ID) for live Preprod reads

### 2. Configure External Provider Credentials (Server-Side Only)
Copy the template and add your free-tier Preprod token (**never commit `.env` files**):

```bash
cp frontend/.env.example frontend/.env
```

Edit `frontend/.env`:
```bash
CARDANO_NETWORK=preprod       # preprod | devnet (mainnet and preview are rejected)
CARDANO_PROVIDER=koios        # koios | blockfrost | yaci
KOIOS_API_TOKEN=<your_free_koios_preprod_token>
# Optional alternative:
# CARDANO_PROVIDER=blockfrost
# BLOCKFROST_PROJECT_ID=preprod<your_project_id>

# Optional AI Risk Sentinel (USD 0 — strictly server-side, zero financial authority):
# Option A (Local open-weights, zero API key): AI_PROVIDER=llama_cpp or AI_PROVIDER=ollama
# Option B (Cloud free tier): AI_PROVIDER=gemini, AI_MODEL=gemini-2.0-flash, AI_API_KEY=<your_free_key>
# Option C (Deterministic Layer A only): AI_PROVIDER=none
AI_PROVIDER=llama_cpp
AI_MODEL=qwen2.5-1.5b-instruct-q4_k_m
AI_BASE_URL=http://127.0.0.1:8088/v1
AI_API_KEY=
AI_REQUEST_TIMEOUT_MS=45000
```

> **Credential Boundary:** `KOIOS_API_TOKEN`, `BLOCKFROST_PROJECT_ID`, and `AI_API_KEY` are read exclusively by the local Node BFF (`frontend/server/index.ts`) and are never bundled into `frontend/dist` or exposed to the browser. If no AI provider is running or configured, the console transparently degrades to `DETERMINISTIC_ONLY` while preserving all Cardano Plutus V3 boundaries.

### 3. Launch the Console with One Command

```bash
just frontend
```

Open **`http://127.0.0.1:5173`** in your browser:
- **Overview:** Inspects the live Preprod Demo Vault (`1,000 tADA` / `100 tADA` MAOB / Epoch 1 / `Settings paused=false`) and lets you test the **Financial Exposure Simulator**.
- **Policies & Audit:** Inspect the 4 independent authorities, ContractsLibrary `Settings`, public manifests, and the 9-step Certification Vault reconciliation (`1,000 + 50 - 100 - 80 - 870 = 0 tADA`).
- **Connect Wallet (Optional CIP-30):** Connect **Lace** (Preprod Testnet) to verify authority resolution or create your own independent Preprod vault instance via **Create Vault** using your own Preprod tADA and pure-ADA collateral.

---

## Verified Cardano Preprod Deployments (`network_magic = 1`)

Public machine-verifiable manifests live in [`deployments/preprod/`](deployments/preprod/) and can be independently verified against live Preprod without private keys via `cd off-chain && npx tsx scripts/verify-preprod-manifests.ts`.

| Instance | Status | Policy ID / Script Hash | Script Address (Preprod) | Initialization TXID |
|---|---|---|---|---|
| **ContractsLibrary `Settings`** | `ACTIVE` (`paused=false`) | `c9aae63de00e7cb5fb66ac84dff71c4be021461f1f0e5e2b0163200c` | `addr_test1wry64e3auq88ed0mv6kgfhlhr397qg2xru0suh3tq93jqrqxcxe2e` | [`bc640e5e...e39a57ee`](https://preprod.cardanoscan.io/transaction/bc640e5ef43faefe8fb2fe4d46596a509e021498bbe20de43614fb6be39a57ee) |
| **Demo Vault** (`1,000 tADA / 100 tADA MAOB`) | **`ACTIVE`** | `a209eb7629301efdc7dea49dd9d02e6c7e7824dec23c13b14d986bd9` | `addr_test1wz3qn6mk9ycpalw8m6jfmkws9ek8u7pymmprcya3fkvxhkg2f75le` | [`84cbc2f8...b18c3f3c`](https://preprod.cardanoscan.io/transaction/84cbc2f8bfc0ebccb7261c2623c20fef369f610539df36595048a112b18c3f3c) |
| **Certification Vault** (Full E2E + Terminal Recover) | `CLOSED` (NFT burned) | `b872366022694ae890d4b717783cccc1e4b0afc733d38292ddc1e704` | `addr_test1wzu8ydnqyf5546ys6jm3w7puenq7fv90cuea8q5jmhq7wpqf9s5gh` | [`57df72ca...a926d263`](https://preprod.cardanoscan.io/transaction/57df72cad15e6e1ff78d389c873bb4aac5276bed97431059c2e9e6b8a926d263) |

### Representative Verified Preprod Transactions (`Certification Vault`)

- **Epoch 1 (`100 tADA` MAOB):** Spend `40 tADA` ([`475bc3b3...`](https://preprod.cardanoscan.io/transaction/475bc3b334ed620e0cefbffe6f9bb6d2a2f0f54c347f579db3bc70bff0c84efa)), Spend `35 tADA` ([`da2118bf...`](https://preprod.cardanoscan.io/transaction/da2118bfdb854548d990b9ca1107cf1a7c83aafdb16c1b4ea830d0d57f4e2350)), Spend `25 tADA` exact ([`1ab21c00...`](https://preprod.cardanoscan.io/transaction/1ab21c00da8a9ecda94c0811a291882931e5d4ad91b3ca6687f35bfc0cbd5d98)), Deposit `+50 tADA` with budget unchanged at `0` ([`29b655d9...`](https://preprod.cardanoscan.io/transaction/29b655d99fa4e9adc8e75c95b967046810bc28142fea37c3d45b0e510dba4ba7)).
- **Epoch 2 (`80 tADA` MAOB):** Independent RenewBudget ([`1e2a3140...`](https://preprod.cardanoscan.io/transaction/1e2a314018742844867f45ffdaf0748128e931615ec6243fa43811fdfe83c69a)), Spend `20 tADA` ([`9255a3bd...`](https://preprod.cardanoscan.io/transaction/9255a3bde17d34066647a7ee0ecb55145d52f8aa9e43edceac8b88ec03828cfc)), isolated Settings pause applied ([`d19dcea0...`](https://preprod.cardanoscan.io/transaction/d19dcea07d7916c51613df0afdf61f25242797113f331163ec8dd3ad0418ae3b)) & unpaused ([`f0173e3c...`](https://preprod.cardanoscan.io/transaction/f0173e3c900f9d903cff95b61e141adeaf191e1173cd6d01e9eaa9fd362492da)), Spend `60 tADA` exhausting MAOB ([`24f15cb8...`](https://preprod.cardanoscan.io/transaction/24f15cb8c37b9c1d2e93aaadfa6fc0c88dfccaa8213d66ebebd7f408a02bc2b0)).
- **Terminal Recovery (`870 tADA` with `MAOB=0` and `Settings paused=true`) + State NFT Burn:** [`2417f771...42499717`](https://preprod.cardanoscan.io/transaction/2417f7716291d53b1a877aff49bb11a3f772277defa1a4162fe9f67d42499717), followed by Settings reactivation ([`b358efce...`](https://preprod.cardanoscan.io/transaction/b358efce46f95a397d504ce2331c9787a198f3f509f741f43e759dd0c7ffc7f0)) for the active Demo Vault.

---

## Commands Reference

```bash
just build           # Build Aiken Plutus V3 blueprint + MeshJS off-chain library
just test            # Full regression: Aiken (53) + MeshJS unit + Yaci DevKit E2E
just frontend        # Start local BFF (4310) + Enterprise Treasury Console (5173)
just frontend-build  # Strict TypeScript check + Vite production build
just frontend-test   # Frontend Vitest unit suite (simulator, CIP-30, lifecycle, BigInt)
just frontend-e2e    # Playwright real browser E2E, visual screenshots & WCAG 2.2 AA axe-core
just clean           # Remove regenerable build artifacts
```

## Repository Structure

```
ai-financial-firewall/
├── Justfile                    # Top-level task orchestration
├── on-chain/                   # Aiken Plutus V3 validators (financial_firewall + ContractsLibrary)
├── off-chain/                  # MeshJS v2 library (builders, Koios/Blockfrost/Yaci, collateral & BigInt guards)
├── frontend/                   # Enterprise Treasury Protection Console (React + Vite + hardened local BFF)
├── devnet/                     # Local Yaci DevKit ephemeral chain & E2E smoke tests
├── deployments/preprod/        # Public verified Cardano Preprod deployment manifests
├── blueprint/                  # Regenerable CIP-57 Plutus blueprint (plutus.json)
├── spec/                       # Architecture, financial invariants, threat model, and ADRs
└── README.md
```

## Official Tooling & Verified Baseline

| Component | Verified Version |
|---|---|
| `cardano-init` | `0.6.1` (`d2f47310b528a7e3818a5527cd1198009b8ad359`) |
| `Aiken` | `v1.1.24+bacbeb3` (Plutus v3, `aiken-lang/stdlib v4.0.0`) |
| `ContractsLibrary` (on-chain / off-chain) | `v0.1.0` / `@contracts-library/meshjs 0.2.0` |
| `MeshJS` | `@meshsdk/core 2.0.1`, `@meshsdk/provider 1.9.2` |
| `Yaci DevKit` | `0.12.0` (`092380c`) |
| `React` / `Vite` / `Playwright` | `18.3.1` / `6.4.6` / `1.50.1` |
| `Node.js` / `npm` / `Just` | `v22.23.5` / `10.9.9` / `1.59.0` |

## Network Architecture & Known Limitations

- **Authorized Networks:** Cardano **Preprod** (`network_magic = 1`, `network_id = 0`) and local **Yaci DevKit**. Mainnet and Preview are strictly rejected by `validateNetworkGate()` and the CIP-30 adapter (`QA006-04`: legacy scaffold references to Preview/Demeter are superseded by Koios/Blockfrost Preprod + Yaci local Devnet; Demeter is NOT required).
- **CIP-30 Preview vs Preprod Disambiguation:** Because CIP-30 `getNetworkId()` returns `0` for both Preview and Preprod, the frontend reconciles connected wallet UTxOs against the configured Preprod provider and blocks signing on mismatch or stale UTxOs (`RUN006-OBS-LACE-001`).
- **Collateral Requirement (`QA006-01`):** Plutus V3 transactions require a dedicated pure-ADA collateral UTxO (`>= 5 tADA`, recommended `10 tADA`) separated from operational UTxOs. The collateral safety guard isolates collateral automatically and blocks unsafe builds.
- **Testnet MVP Notice:** `@contracts-library/meshjs` is pre-release (`0.2.0`), AI Risk Sentinel is strictly advisory (`INV10`), manual Chrome Lace popup decline (`FC029`) remains human-verified, and property-based fuzzing is planned for `RUN009`.

## Technical Documentation

- [`spec/architecture.md`](spec/architecture.md) — Protocol & multivalidator architecture
- [`spec/financial-firewall.md`](spec/financial-firewall.md) — Datum, redeemers & transition rules
- [`spec/financial-invariants.md`](spec/financial-invariants.md) — Formal invariants (`INV01`–`INV10`)
- [`spec/threat-model.md`](spec/threat-model.md) — Threat model & single-authority compromise matrix
- [`spec/adr/`](spec/adr/) — Architecture Decision Records (`ADR-001`, `ADR-002`)
- [`deployments/preprod/`](deployments/preprod/) — Reproducible public Preprod deployment manifests
