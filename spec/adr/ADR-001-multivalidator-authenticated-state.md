# ADR-001 — Core Financial Firewall Architecture Decisions (RUN005)

- **Status:** Accepted (Architecture Freeze — RUN005 CORE02)
- **Date:** 2026-12-10
- **Scope:** AI Financial Firewall (C11 V4)

## Decision 1: Single Plutus V3 Multivalidator (`mint` + `spend`)

- **Choice:** Implement both the one-shot state NFT policy (`mint`) and the vault state machine (`spend`) inside a single parameterized Aiken validator `financial_firewall(config: FirewallConfig)`.
- **Rationale:** In Plutus V3, a multivalidator shares one script hash (`own_policy == own_script_hash`), eliminating circular parameter dependencies between policy ID and spending validator hash, simplifying state NFT authentication, and ensuring `BurnVault` and `Recover` share identical immutable parameters.

## Decision 2: Immutable Parameters for Authorities and Recovery Destination

- **Choice:** Bake `seed_utxo`, `state_token_name`, `operator`, `renewal_authority`, `recovery_authority`, `recovery_destination`, `settings_policy`, and `settings_token_name` into `FirewallConfig` (validator parameters), keeping `VaultDatum` minimal (`state_version`, `epoch`, `initial_budget`, `remaining_budget`).
- **Rationale:** Cryptographically eliminates any in-datum authority mutation attack surface. Role independence (`operator != renewal_authority != recovery_authority`) is enforced on-chain during `InitVault`.

## Decision 3: Deposit Authorization Policy

- **Choice:** Require authorization by at least one known protocol role (`operator || renewal_authority || recovery_authority`) via `contracts_library/authorization.is_authorized` for `Deposit`.
- **Rationale:** Permissionless deposits would allow any third party to continuously consume the single vault UTxO with dust deposits (UTxO contention DoS). Allowing any of the three legitimate roles preserves operational convenience while blocking unauthorized contention.

## Decision 4: Terminal Recovery Semantics with Conservation Inequality

- **Choice:** `Recover` is terminal — it burns the unique state NFT (`-1` via `BurnVault`), allows zero continuing script outputs, requires `recovery_authority`, operates independently of `remaining_budget` and `Settings`, and enforces `recovered_out > 0 && non_dest_out <= external_in`.
- **Rationale:** Guarantees closed vault instances can never be replayed (`seed_utxo` is already spent), guarantees zero lovelace of vault capital can be diverted to unauthorized addresses, and guarantees funds cannot be permanently locked even if no external fee-payer UTxO is available during an emergency.

## Decision 5: Dual Effective ContractsLibrary Integration (`v0.1.0` / `v0.2.0`)

- **Choice:**
  1. Delegate all role authorization checks to `contracts_library/authorization.is_authorized`.
  2. Integrate `contracts_library/settings/utils.get_settings_datum` (and `@contracts-library/meshjs` off-chain) as a complementary operational pause switch exclusively on ordinary `Spend` transitions.
- **Rationale:** Uses two real, installed primitives of ContractsLibrary `0.1.0`/`0.2.0` with clear product value (composable credentials + emergency spend pause), without granting `Settings` any authority over `MAOB`, authorities, or `Recover`, and without copying Smart Wallet `Close` semantics.
