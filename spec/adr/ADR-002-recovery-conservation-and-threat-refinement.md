# ADR-002 — Recovery Conservation Precision, Authority Threat Boundaries & Error Classification (RUN006)

- **Status:** Accepted (RUN006 PRE-GATE03 — Closes RUN005 QA Observations OBS01–OBS05)
- **Date:** 2026-12-10
- **Supersedes / Refines:** `ADR-001` (clarifications only; no on-chain validator semantic change)

## 1. Mathematical Boundary of `validate_recovery_conservation` (OBS02)

In `on-chain/lib/financial_firewall/accounting.ak`, terminal `Recover` enforces:

- `recovered_out > 0` (all outputs to `recovery_destination` are ADA-only with `reference_script == None`)
- `non_dest_out <= external_in`

By Cardano ledger conservation:

```
vault_in + external_in = recovered_out + non_dest_out + fee
```

Rearranging gives the exact **minimum on-chain guarantee**:

```
recovered_out = vault_in + (external_in - non_dest_out) - fee >= vault_in - fee
```

### Explicit Distinction Between Layers

1. **Minimum On-Chain Guarantee:** Zero lovelace from `vault_in` can be diverted to any output address other than `recovery_destination`. At minimum `vault_in - fee` reaches `recovery_destination`, and the validator permits recovery even when `external_in == 0` (emergency self-funded fee path, reducing funds-locking risk without claiming absolute zero risk).
2. **Expected Legitimate Off-Chain Builder Behavior:** `FinancialFirewallContract.buildRecover` sets the output to `recovery_destination` equal to `vault_in` (100% of vault capital) and funds `fee` from `payerWallet` (`external_in >= fee`, `non_dest_out = external_in - fee <= external_in`).
3. **Observed Transaction Outcome:** Audited per transaction in Preprod/Devnet reconciliation reports by comparing `delta(recovery_destination)` against `vault_in` and recording external fee payer TX fees separately.

### Decision on On-Chain Semantics

We retain the certified RUN005 Plutus V3 validator unchanged (`7c6b614ed81db652e7e299d276aa974fcec4eeab88f0e5949a22dade`) because `non_dest_out <= external_in` prevents 100% of fund diversion while preserving emergency recovery liveness when external fee UTxOs are scarce. Tightening to `recovered_out >= vault_in` would force external fee funding even in emergencies and is unnecessary for security.

## 2. Granular Authority Compromise Analysis (OBS03)

Authority compromise is **not** all-or-nothing. Each role carries a distinct blast radius, refined in `spec/threat-model.md`:

- **Operator compromise alone:** Bounded per epoch by MAOB; cannot renew, recover, burn, unpause `Settings`, or alter parameters.
- **Renewal Authority compromise alone:** Can authorize a new epoch and higher MAOB outside intended corporate policy (does not move funds directly without Operator, nor alter `recovery_destination`).
- **Recovery Authority compromise alone:** Can trigger terminal `Recover` and burn the state NFT, evacuating funds **strictly** to the immutable `recovery_destination` (cannot redirect funds to an attacker address).
- **Recovery Destination compromise alone:** Cannot withdraw funds on its own unless `Recovery Authority` also executes `Recover`; compromises custody of funds *if and only if* recovery is triggered.
- **Settings Authority compromise alone:** Can pause ordinary `Spend` (temporary operational liveness impact); cannot alter MAOB, authorities, or block `Recover`.

## 3. Strict Rejection Classification (OBS01)

Off-chain negative test verification must never treat arbitrary exceptions (timeouts, network failures, insufficient funds, builder bugs) as on-chain validator proof. `off-chain/src/firewall/errors.ts` introduces strict deterministic classification into `VALIDATOR_PHASE2`, `LEDGER_PHASE1`, `OFFCHAIN_VALIDATION`, `INSUFFICIENT_FUNDS`, `PROVIDER_ERROR`, `NETWORK_TIMEOUT`, and `UNKNOWN`.

## 4. MAOB Precision (OBS05)

MAOB (*Maximum Authorized Outflow Budget*) is defined precisely as the **cumulative ordinary net vault capital debit limit per authorization epoch**. It is not described as a universal maximum-loss guarantee across all possible failure modes.
