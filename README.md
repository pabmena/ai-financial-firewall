# AI Financial Firewall

**Compromise-Resilient Treasury Protocol** — Cardano DevX Hackathon 2026

> *AI detects risk. Cardano enforces financial boundaries. Quality Engineering verifies both.*

## Project Identification

- **Project / Team Name:** AI Financial Firewall
- **Participant (Individual):** Pablo Ariel Menardi (`@pabmena`)
- **Competition:** Cardano DevX Hackathon 2026
- **Repository:** `https://github.com/pabmena/ai-financial-firewall`

## General Objective (Planned Scope)

AI Financial Firewall is planned as an on-chain treasury protection protocol on Cardano designed to enforce cumulative authorized outflow boundaries, separate operational and renewal authorities, preserve financial conservation invariants, and pair deterministic on-chain enforcement with non-custodial risk monitoring.

## Current Status (Hackathon Testnet MVP — Preprod Certified in RUN006)

> **Scope Notice:** This project is a **Cardano Preprod testnet hackathon MVP**. Hackathon QA and Preprod verification validate protocol invariants against defined test suites; they do **not** constitute an independent third-party Mainnet security audit, nor commercial production deployment.

- **Completed and verified:**
  - Official scaffold generated via `cardano-init v0.6.1` (`--on-chain aiken --off-chain meshjs --devnet yaci --contracts-library`); first commit (`5113cf7cf8dbda8f0d95b4430e858b47020b8806`) preserved untouched.
  - Architecture, MAOB financial invariants (`INV01`–`INV10`), granular threat model, and ADRs documented under [`spec/`](spec/).
  - Plutus V3 single-script multivalidator (`on-chain/validators/financial_firewall.ak`, unparameterized hash `7c6b614ed81db652e7e299d276aa974fcec4eeab88f0e5949a22dade`) enforcing authenticated state NFT, MAOB cumulative ordinary net debit limits per epoch, independent roles (`Operator`, `Renewal Authority`, `Recovery Authority`), non-regenerating `Deposit`, independent `RenewBudget`, terminal `Recover`/`BurnVault`, and effective `ContractsLibrary` integration (`contracts_library/authorization.is_authorized` + `Settings` pause gate on ordinary `Spend`).
  - Browser-safe MeshJS v2 provider layer (authenticated Koios Preprod primary, Blockfrost Preprod configurable fallback, Yaci DevKit local regression), strict Preprod/Devnet network gate (rejects Mainnet & Preview), transaction lifecycle manager, strict rejection classifier, read-only `FirewallVaultService`, and public deployment manifest verifier under `off-chain/src/firewall/`.
  - **Live Cardano Preprod Deployment (`network_magic = 1`, Conway epoch `330`):** ContractsLibrary `Settings`, full `Certification Vault` E2E lifecycle (`1,000 tADA / 100 tADA MAOB` -> `CLOSED` with NFT burned and `0 lovelace` discrepancy), and live `Demo Vault` (`1,000 tADA / 100 tADA MAOB`, `ACTIVE`).
  - Public reproducible manifests published under [`deployments/preprod/`](deployments/preprod/).
- **Planned for subsequent phases (not yet implemented):**
  - Preprod frontend application runnable with a single command (`RUN007`).
  - Non-custodial AI Risk Sentinel (`P1`, zero on-chain financial authority).
  - Business pitch PDF.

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

## External Provider Configuration

Public read queries require no private wallet. Configure external credentials locally (never commit secrets; see [`off-chain/.env.example`](off-chain/.env.example)):

```bash
CARDANO_NETWORK=preprod
CARDANO_PROVIDER=koios        # or blockfrost
KOIOS_API_TOKEN=              # Koios Preprod Free Tier bearer token
BLOCKFROST_PROJECT_ID=        # Optional Blockfrost Preprod project ID
```

## Technical Documentation

- [`spec/architecture.md`](spec/architecture.md) — Protocol & multivalidator architecture
- [`spec/financial-firewall.md`](spec/financial-firewall.md) — Datum, redeemers & transition rules
- [`spec/financial-invariants.md`](spec/financial-invariants.md) — Formal invariants (`INV01`–`INV10`)
- [`spec/threat-model.md`](spec/threat-model.md) — Threat model & single-authority compromise matrix
- [`spec/adr/`](spec/adr/) — Architecture Decision Records (`ADR-001`, `ADR-002`)
- [`deployments/preprod/`](deployments/preprod/) — Reproducible public Preprod deployment manifests

## Official Tooling & Verified Baseline

| Component | Verified Version |
|---|---|
| `cardano-init` | `0.6.1` (`d2f47310b528a7e3818a5527cd1198009b8ad359`) |
| `Aiken` | `v1.1.24+bacbeb3` (Plutus v3, `aiken-lang/stdlib v4.0.0`) |
| `ContractsLibrary` (on-chain) | `input-output-hk/contracts-library-aiken v0.1.0` |
| `ContractsLibrary` (off-chain) | `@contracts-library/meshjs 0.2.0` |
| `MeshJS` | `@meshsdk/core 2.0.1`, `@meshsdk/provider 1.9.2` |
| `Yaci DevKit` | `0.12.0` (`092380c`) |
| `Node.js` / `npm` | `v22.23.5` / `10.9.9` |
| `Just` | `1.59.0` |

---

## Scaffold Architecture (`cardano-init`)

```
ai-financial-firewall/
├── Justfile                    # Task orchestration
├── AGENTS.md                   # Guidance for AI coding agents (CLAUDE.md imports it)
├── on-chain/                   # Aiken
├── off-chain/                  # MeshJS (TypeScript)
├── devnet/                     # Yaci DevKit (TypeScript)
├── blueprint/                  # CIP-57 Plutus blueprint (drop or build plutus.json here)
├── spec/                       # Protocol specification (plain Markdown)
└── README.md
```

## Quick Start

```bash
just build    # Build all components (on-chain first, so the blueprint exists)
just test     # Build the blueprint, then run every component's tests in order
just clean    # Remove build artifacts
```

## Development

`build`, `test`, and `clean` run from the top level. Some components also expose a long-running `dev` — a watch mode, a local devnet, or a REPL. Not every component has one (it's optional), so check with `just -f <dir>/Justfile --list` and run it directly, e.g. `just -f <dir>/Justfile dev`.

When a component provisions a local devnet, its `dev` writes the connection details into `.env` and the off-chain component connects to it automatically; with no local devnet it falls back to Demeter's Blockfrost-compatible API (needs `DEMETER_API_KEY`). You never wire this by hand — it follows the presence of `INDEXER_URL` in `.env`.

## On-chain: Aiken

The `on-chain/` directory contains the smart contract logic written in Aiken.

```bash
just build-on-chain
just test-on-chain
```

## Off-chain: MeshJS

The `off-chain/` directory contains the transaction building and submission logic written in TypeScript.

```bash
just build-off-chain
just test-off-chain
```

## contracts-library (beta)

The gift card is gated by a **Settings** instance from IOG's [contracts-library](https://github.com/input-output-hk/contracts-library): while its `pause_protocol` flag is `true`, no gift card can be redeemed. The Settings validator ships precompiled in `@contracts-library/meshjs`, so it isn't in `blueprint/plutus.json`. Drive it from the off-chain component, launching Settings before creating any gift card:

```bash
just -f off-chain/Justfile settings-init          # launch Settings (unpaused); saves settings.json
just -f off-chain/Justfile create <name> <lovelace>
just -f off-chain/Justfile pause                  # redeeming now fails
just -f off-chain/Justfile unpause
just -f off-chain/Justfile redeem <create-tx-hash>
```

The library is pre-release and not audited: its behavior and script hashes may change between v0.x versions.

## Devnet: Yaci DevKit

The `devnet/` directory runs a local throwaway chain via Yaci DevKit. `just test-integration` spins it up, runs an integration smoke test, and tears it down; `just -f devnet/Justfile dev` starts a persistent devnet that off-chain components connect to automatically (via `.env`).

```bash
just test-integration
```

## Network

The active network is controlled by a single variable — `CARDANO_NETWORK` in [`.env`](.env) — which every component reads at runtime. This project is generated for **preview**:

```bash
CARDANO_NETWORK=preview
```
To target a different network, edit that one line to `preview`, `preprod`, or `mainnet` and re-run your component's `just` task. Public networks also require a [Demeter](https://demeter.run) API key for that network (`DEMETER_API_KEY`) — set it alongside `CARDANO_NETWORK` in `.env`.
