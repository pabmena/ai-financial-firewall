# Threat Model — AI Financial Firewall (C11 V4)

## 1. Security Posture Statement

This threat model defines the boundaries enforced by the C11 V4 deterministic on-chain protocol. Hackathon QA certification verifies protocol properties against defined unit, adversarial, and Devnet test suites; it is **not** an independent third-party Mainnet security audit.

## 2. Threats Within Core Protocol Scope

| Threat | Attack Vector | On-Chain Mitigation |
|---|---|---|
| Compromised Operator / operational key | Drains full treasury in 1 tx or many small txs | `Spend` enforces `actual_debit <= remaining_budget` (`INV02`, `INV03`); cumulative ordinary outflow per epoch bounded by `MAOB`. |
| Operational admin privilege escalation | Operator tries `RenewBudget`, `Recover`, authority swap, or close | `operator` credential rejected by `RenewBudget`, `Recover`, `BurnVault`; authorities & destination are immutable validator parameters (`INV08`). |
| Manipulated frontend / backend | Lies about `declared_debit` in redeemer or skips UI checks | Validator computes `actual_debit = vault_in - vault_out` directly from tx context and rejects `declared_debit != actual_debit` (`INV02`, `INV10`). |
| Direct smart contract submission | Attacker bypasses UI/backend and submits crafted Plutus tx | All checks execute deterministically in Plutus V3 `spend`/`mint` handlers (`INV10`). |
| Compromised or unavailable AI | AI fails, stalls, or emits malicious signals | AI holds zero on-chain financial authority; protocol operates and recovers with AI absent (`INV10`). |
| Concurrent requests on same state | Two txs attempt to spend the same vault UTxO simultaneously | Cardano eUTxO linear state guarantees at most one tx consumes the authenticated UTxO; the competing tx fails cleanly in the ledger (`CP038`). |
| Fake financial state / UTxO spoofing | Attacker locks forged datum at script address without authentic NFT | `spend` requires authentic `(own_policy, state_token_name)` NFT on spent input (`INV06`, `CP008`). |
| Inconsistent state transitions / double satisfaction | Multiple script inputs, multiple continuations, missing continuation, NFT substitution, foreign assets, hidden mint/burn, governance/staking side-effects | Single script input check, single script output check, `without_lovelace == NFT`, `tx.mint == zero` on continuations, `stake_credential == None`, strict tx hygiene (`CP016`–`CP019`, `CP034`–`CP036`). |
| Budget replenishment bypass | Deposit trying to restore `remaining_budget`, or Burn used to bypass Spend | `Deposit` enforces `next_datum == datum`; `BurnVault` requires `recovery_authority` + authenticated vault input (`CP026`, `CP031`). |

## 3. Threats Outside Core Protocol Guarantee

- Simultaneous compromise of independent authorities (`operator` + `renewal_authority` + `recovery_authority`).
- Unknown Cardano ledger, Plutus VM, or node consensus vulnerabilities.
- Undetected bugs in validator logic or compiler toolchain.
- Loss of independent recovery/renewal private keys by the treasury owner.
- Funds held outside the authenticated vault UTxO.
- External RPC/indexer availability (Koios, Blockfrost, Demeter) — affects liveness of third-party queries, not on-chain safety.
