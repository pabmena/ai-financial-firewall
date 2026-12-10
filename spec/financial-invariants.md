# Financial Invariants — AI Financial Firewall (C11 V4)

All calculations operate exclusively on integer lovelace (`Int`).

## INV01 — Valid Budget Bounds
For every valid `VaultDatum`:
- `state_version == 1`
- `epoch >= 1`
- `initial_budget > 0`
- `0 <= remaining_budget <= initial_budget`

## INV02 — Ordinary Outflow Debit
For every `Spend` transition:
- `D = vault_input_lovelace - vault_continuation_lovelace`
- `D > 0`
- `D <= remaining_budget_before`
- `declared_debit == D`
- `remaining_budget_after = remaining_budget_before - D`
- `D` is always computed directly from the authenticated input UTxO and its single authenticated continuation output UTxO.

## INV03 — Cumulative Budget Per Epoch
Within a single authorization epoch `e`:
- `sum(ordinary_vault_debits_in_epoch_e) <= initial_budget_e`
- **Accounting Scope Clarification:** This invariant strictly bounds the cumulative **net capital debit** removed from the authenticated treasury vault across ordinary `Spend` transitions in epoch `e`. It does not restrict external third-party funds independently contributed and paid out in the same transaction (e.g., external fee payer UTxOs).

## INV04 — Non-Regenerating Deposits
For every `Deposit` transition:
- `vault_continuation_lovelace > vault_input_lovelace`
- `remaining_budget_after == remaining_budget_before`
- `initial_budget_after == initial_budget_before`
- `epoch_after == epoch_before`
- Adding capital NEVER automatically increases or restores the spending budget.

## INV05 — Independent Renewal
- Only `renewal_authority` may authorize `RenewBudget`.
- `epoch_after == epoch_before + 1`.
- `initial_budget_after == new_budget > 0` and `remaining_budget_after == new_budget`.
- `vault_continuation_lovelace >= vault_input_lovelace` (no implicit capital outflow during renewal).
- The cumulative MAOB limit applies per authorization epoch between independent renewals, not as a perpetual lifetime cap across epochs.

## INV06 — Authenticated State Continuity
- Every continuing transition (`Spend`, `Deposit`, `RenewBudget`) consumes exactly 1 authenticated script input holding `(own_policy, state_token_name)` and produces exactly 1 authenticated script continuation output at the exact same address (`stake_credential == None`, `reference_script == None`) carrying `(own_policy, state_token_name)` with quantity `1` and zero foreign native tokens.
- Forking, duplicating, substituting, or losing the state NFT is impossible on-chain.

## INV07 — Financial Conservation & Fee Accounting
- Every net lovelace reduction of the vault UTxO during `Spend` is accounted for in `D = vault_in - vault_out`.
- If transaction fees are funded from the vault itself, those fees reduce `vault_out`, thereby increasing `D` and consuming `remaining_budget` automatically.
- In the primary Devnet demonstration (1,000 ADA / 100 ADA MAOB), transaction fees are paid from external UTxOs so net vault debit reconciles 1:1 with recipient payouts (`40 + 35 + 25 = 100 ADA`, remaining vault capital `900 ADA`).

## INV08 — Administrative Independence
No transition authorized solely by `operator` can:
- Increase `initial_budget` or `remaining_budget`,
- Reset or modify `epoch`,
- Alter `operator`, `renewal_authority`, `recovery_authority`, `recovery_destination`, or `settings_*` (all immutable validator parameters),
- Bypass `MAOB` or `Settings` pause,
- Burn the state NFT or execute `Recover` / arbitrary close.

## INV09 — Exceptional Independent Recovery
- `Recover` is an exceptional, terminal transition authorized exclusively by `recovery_authority`.
- It is outside the ordinary MAOB budget (works even when `remaining_budget == 0` and when `Settings` is paused or absent) and burns the state NFT (`-1`).
- **Minimum on-chain guarantee:** enforcing `recovered_out > 0` and `non_dest_out <= external_in` with ledger conservation `vault_in + external_in = recovered_out + non_dest_out + fee` guarantees zero lovelace of `vault_in` can be diverted to any address other than `recovery_destination`, establishing the on-chain lower bound `recovered_out >= vault_in - fee`.
- **Expected builder behavior vs observed outcome:** the legitimate off-chain builder targets 100% recovery (`recovered_out == vault_in`) with fees funded externally (`external_in >= fee`); each executed transaction is independently reconciled on-chain.
- Its scope and role boundaries are communicated explicitly in `spec/threat-model.md` and `spec/adr/ADR-002-recovery-conservation-and-threat-refinement.md`.

## INV10 — External Component Independence
All invariants INV01–INV09 are enforced deterministically on-chain by Plutus V3 script execution, independent of frontend, backend, AI Risk Sentinel, Koios, or unverified off-chain claims.
