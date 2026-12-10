# Protocol Specification — AI Financial Firewall (C11 V4)

## 1. Datum Schema (`VaultDatum`)

All financial amounts are strictly integer lovelace (`Int`). No floating-point arithmetic is used anywhere.

```aiken
pub type VaultDatum {
  state_version: Int,    // Must equal 1
  epoch: Int,            // Starts at 1, increments by +1 on each RenewBudget
  initial_budget: Int,   // MAOB for current epoch (> 0)
  remaining_budget: Int, // Remaining ordinary budget (0 <= remaining_budget <= initial_budget)
}
```

## 2. Redeemers

```aiken
pub type MintRedeemer {
  InitVault
  BurnVault
}

pub type VaultRedeemer {
  Spend { declared_debit: Int }
  Deposit
  RenewBudget { new_budget: Int }
  Recover
}
```

## 3. State Transitions

### 3.1 `Initialize` (`mint` handler, `InitVault`)

- **Authorization:** `is_authorized(config.renewal_authority, ...)`
- **Role Independence:** `operator != renewal_authority`, `operator != recovery_authority`, `renewal_authority != recovery_authority`, `state_token_name != #""`.
- **One-Shot Anchor:** `config.seed_utxo` must be consumed in `tx.inputs`.
- **Minting:** `tx.mint == assets.from_asset(own_policy, config.state_token_name, 1)`.
- **Vault Output:** Exactly 1 output to `Address(Script(own_policy), None)` with `reference_script == None`, ADA-only + 1 state NFT, and `InlineDatum(VaultDatum { state_version: 1, epoch: 1, initial_budget, remaining_budget })` where `initial_budget > 0` and `remaining_budget == initial_budget`.
- **Tx Hygiene:** Empty `certificates`, `proposal_procedures`, `votes`, `treasury_donation == None`, and restricted `withdrawals` (only zero-lovelace authorized script credentials if applicable).

### 3.2 `Spend` (`spend` handler, `Spend { declared_debit }`)

- **Authorization:** `is_authorized(config.operator, ...)`.
- **ContractsLibrary Pause Gate:** Reads authenticated `ProtocolSettings` reference input `(config.settings_policy, config.settings_token_name)` via `contracts_library/settings/utils.get_settings_datum`; requires `!settings.pause_protocol`.
- **State Authentication & Continuity:** Spent input must carry authentic state NFT; exactly 1 script input and 1 script output at exact `own_input.output.address` (`stake_credential == None`, `reference_script == None`), ADA-only + 1 state NFT; `tx.mint == assets.zero`.
- **Accounting:**
  - `actual_debit = vault_in_lovelace - vault_out_lovelace`
  - `actual_debit > 0`
  - `actual_debit <= datum.remaining_budget`
  - `declared_debit == actual_debit` (rejects inconsistent redeemer claims; budget decrement uses `actual_debit`)
  - `next_datum == VaultDatum { state_version: 1, epoch: datum.epoch, initial_budget: datum.initial_budget, remaining_budget: datum.remaining_budget - actual_debit }`

### 3.3 `Deposit` (`spend` handler, `Deposit`)

- **Authorization:** Any of `operator`, `renewal_authority`, or `recovery_authority` via `is_authorized` (prevents third-party UTxO contention / griefing attacks while allowing authorized funding).
- **Accounting:** `vault_out_lovelace > vault_in_lovelace`; `next_datum == datum` (budget and epoch MUST NOT change).
- **Continuity & Hygiene:** Same single-input/single-output NFT continuity, `tx.mint == assets.zero`, and tx hygiene; independent of `Settings`.

### 3.4 `RenewBudget` (`spend` handler, `RenewBudget { new_budget }`)

- **Authorization:** Strictly `is_authorized(config.renewal_authority, ...)`. Operator alone cannot execute.
- **Accounting:** `new_budget > 0`, `vault_out_lovelace >= vault_in_lovelace` (no implicit withdrawal), `next_datum == VaultDatum { state_version: 1, epoch: datum.epoch + 1, initial_budget: new_budget, remaining_budget: new_budget }`.
- **Continuity & Hygiene:** Same single-input/single-output NFT continuity, `tx.mint == assets.zero`, and tx hygiene; independent of `Settings`.

### 3.5 `Recover` (`spend` handler, `Recover` + `mint` handler, `BurnVault`)

- **Semantics:** **Terminal recovery.** Burns the unique state NFT (`-1`) so the closed vault instance cannot be reused or reminted (its `seed_utxo` was already spent at `Initialize`).
- **Authorization:** Strictly `is_authorized(config.recovery_authority, ...)` verified in **both** `spend` (`Recover`) and `mint` (`BurnVault`).
- **Independence:** Succeeds even when `datum.remaining_budget == 0`, even when `Settings` is paused or unavailable, and without any AI/frontend/backend dependency.
- **Destination & Conservation:**
  - Zero continuing outputs to `Script(own_policy)`.
  - `tx.mint == assets.from_asset(own_policy, config.state_token_name, -1)`.
  - Every output to `config.recovery_destination` is ADA-only with `reference_script == None`.
  - Let `external_in = sum_lovelace(inputs != own_input)`, `non_dest_out = sum_lovelace(outputs where address != config.recovery_destination)`, `recovered_out = sum_lovelace(outputs where address == config.recovery_destination)`.
  - Requires `recovered_out > 0` AND `non_dest_out <= external_in`.
  - Guarantees zero lovelace of `vault_in` can be diverted to any unauthorized address (while still allowing external fee payers to receive change OR emergency self-funded fee recovery if external inputs are absent).
- **No Generic Close:** There is no `Close` redeemer available to `operator` or any other role.
