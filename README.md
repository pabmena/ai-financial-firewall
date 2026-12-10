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

## Current Status (Core Protocol Certified on Local Devnet — RUN005)

- **Completed and verified:**
  - Official scaffold generated via `cardano-init v0.6.1` (`--on-chain aiken --off-chain meshjs --devnet yaci --contracts-library`); first commit (`5113cf7cf8dbda8f0d95b4430e858b47020b8806`) preserved untouched.
  - Core architecture, financial invariants (`INV01`–`INV10`), threat model, and ADR documented under [`spec/`](spec/).
  - Plutus V3 single-script multivalidator (`on-chain/validators/financial_firewall.ak` + modular domain libraries under `on-chain/lib/financial_firewall/`) implementing authenticated state NFT, MAOB enforcement, independent roles (`Operator`, `Renewal Authority`, `Recovery Authority`), non-regenerating `Deposit`, independent `RenewBudget`, terminal `Recover`/`BurnVault`, and effective `ContractsLibrary` integration (`contracts_library/authorization.is_authorized` + `Settings` pause gate on ordinary `Spend`).
  - Off-chain MeshJS v2 transaction builders and unit tests under `off-chain/src/firewall/`.
  - `just build` verified (`0` errors, `0` warnings; 7 compiled Plutus V3 validators bundled).
  - `just test` verified (`53/53` Aiken tests including `46` Financial Firewall unit & adversarial checks, `12/12` MeshJS unit tests, and full live Yaci DevKit Devnet E2E certification for the `1,000 ADA / 100 ADA MAOB` lifecycle, phase-2 script rejections, phase-1 UTxO contention test, ContractsLibrary `Settings` pause, and terminal recovery).
- **Not yet implemented (planned for subsequent development phases):**
  - Cardano Preprod deployment (deployed script addresses and policy IDs will be published here once executed).
  - Preprod frontend application runnable with a single command.
  - Non-custodial AI Risk Sentinel and evaluation components.
  - Business pitch PDF.

> **Security Note:** Hackathon QA and Devnet E2E verification validate protocol invariants against defined test suites; they do not substitute for an independent third-party Mainnet security audit.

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
