# Architecture — AI Financial Firewall (C11 V4)

## 1. Overview

**AI Financial Firewall (C11 V4 — Compromise-Resilient Treasury Protocol)** is an on-chain treasury protection protocol on Cardano (Plutus V3 / Aiken 1.1.24) that limits cumulative ordinary capital outflow per authorization epoch using a deterministic **Maximum Authorized Outflow Budget (MAOB)**, even if operational credentials, frontend, backend, or AI components are compromised.

## 2. On-Chain Component Architecture

### 2.1 Single-Script Multivalidator (`on-chain/validators/financial_firewall.ak`)

The core protocol is implemented as a parameterized **Aiken Plutus V3 multivalidator** exposing `mint`, `spend`, and fail-closed `else` handlers under a single script hash (`own_policy == own_script_hash`):

- **Eliminates circular dependency** between minting policy ID and spending script hash.
- **One-shot State NFT (`own_policy`, `config.state_token_name`)** authenticates the unique live vault UTxO on-chain (never via off-chain filtering).
- **ADA-only + Technical State NFT**: the vault UTxO strictly holds lovelace plus exactly 1 unit of `(own_policy, state_token_name)` (`assets.without_lovelace(value) == assets.from_asset(own_policy, state_token_name, 1)`). Foreign tokens are forbidden.
- **Enterprise-only Script Address**: `Address { payment_credential: Script(own_policy), stake_credential: None }` — prevents staking credential hijacking.

### 2.2 Modular Domain Separation (`on-chain/lib/financial_firewall/`)

| Module | Responsibility |
|---|---|
| `types.ak` | `FirewallConfig`, `VaultDatum`, `MintRedeemer`, `VaultRedeemer`, `STATE_VERSION` |
| `auth.ak` | Authority independence checks and ContractsLibrary `is_authorized` delegation |
| `state.ak` | Authenticated NFT validation, datum validation, single-input/single-output continuity, tx hygiene |
| `accounting.ak` | Deterministic integer lovelace debit, deposit, renewal, and terminal recovery conservation rules |
| `validators/financial_firewall.ak` | Plutus V3 multivalidator wiring `mint` (`InitVault`, `BurnVault`), `spend` (`Spend`, `Deposit`, `RenewBudget`, `Recover`), and fail-closed `else` |

### 2.3 Immutable Parameters (`FirewallConfig`)

Security-critical roles and bindings are compile-time validator parameters, making them cryptographically immutable across all ordinary transitions:

- `seed_utxo: OutputReference` — one-shot anchor UTxO consumed exclusively during `Initialize`.
- `state_token_name: AssetName` — non-empty technical NFT identifier.
- `operator: Credential` — authorized for ordinary `Spend` within MAOB (and `Deposit`).
- `renewal_authority: Credential` — independent authority for `Initialize` and `RenewBudget` (and `Deposit`).
- `recovery_authority: Credential` — independent authority for terminal `Recover` and `BurnVault` (and `Deposit`).
- `recovery_destination: Address` — fixed immutable destination for emergency fund evacuation.
- `settings_policy: PolicyId` & `settings_token_name: AssetName` — authenticated ContractsLibrary `Settings` instance used as a complementary pause switch on ordinary `Spend`.

## 3. Effective Integration with ContractsLibrary (`v0.1.0` on-chain / `v0.2.0` off-chain)

1. **`contracts_library/authorization.is_authorized`**:
   - All role authorization checks (`operator`, `renewal_authority`, `recovery_authority`) delegate to `contracts_library/authorization.is_authorized(credential, tx.extra_signatories, tx.withdrawals)`.
   - Supports independent `VerificationKey` signatures in RUN005 and composes natively with `Script` credentials (multisig/DAO/smart-wallet via withdraw-0) without modifying the vault validator.
2. **`contracts_library/settings/utils.get_settings_datum` + `@contracts-library/meshjs`**:
   - Ordinary `Spend` reads the authenticated `ProtocolSettings` reference input via `protocol_settings.read(tx, config.settings_policy, config.settings_token_name)` and blocks ordinary spending while `pause_protocol == True`.
   - **Strict privilege boundary:** `Settings` CANNOT alter `MAOB`, `epoch`, authorities, or `recovery_destination`.
   - **Recovery independence:** `Recover`, `Deposit`, and `RenewBudget` do NOT depend on `Settings` availability or state — funds can always be evacuated to `recovery_destination` even if `Settings` is paused or unreachable.
   - **Settings administration:** Managed by a non-operator governance/guardian key (e.g., Renewal or Recovery authority in E2E), never by the Operator alone.

## 4. Minimal Off-Chain Architecture (`off-chain/src/firewall/`)

- `types.ts`: TypeScript representations of `FirewallConfig`, `VaultDatum`, redeemers, and Plutus Data codecs (integer `bigint` lovelace only).
- `contract.ts`: `FinancialFirewallContract` MeshJS v2 (`TxBuilder`) transaction builders for `initialize`, `spend`, `deposit`, `renewBudget`, `recover`, plus raw/adversarial builder helpers for Devnet negative tests.
- Uses `blueprint/plutus.json` bundled via `scripts/bundle-blueprint.mjs` (zero direct cross-directory source imports, preserving the `cardano-init` interface contract).

## 5. Explicit Assumptions (RUN005)

- Single active vault instance per `seed_utxo` (multi-vault productization is out of scope for RUN005).
- ADA-only treasury capital; the state NFT is strictly a technical authentication marker.
- Transaction fees in the primary 1,000 / 100 ADA Devnet demonstration are funded by external fee-payer UTxOs; when paid from the vault during `Spend`, fees are automatically accounted as part of `actual_debit = vault_in - vault_out <= remaining_budget`.
- No frontend, AI Risk Sentinel, or Preprod deployment in RUN005 (scheduled for subsequent runs).
