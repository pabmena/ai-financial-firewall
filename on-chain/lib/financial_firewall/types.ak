use cardano/address.{Address, Credential}
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{OutputReference}

/// Current schema version of `VaultDatum`.
pub const state_version: Int = 1

/// Immutable compile-time parameters binding a single Financial Firewall vault
/// instance to its one-shot anchor UTxO, independent roles, recovery target,
/// and ContractsLibrary Settings circuit breaker.
pub type FirewallConfig {
  seed_utxo: OutputReference,
  state_token_name: AssetName,
  operator: Credential,
  renewal_authority: Credential,
  recovery_authority: Credential,
  recovery_destination: Address,
  settings_policy: PolicyId,
  settings_token_name: AssetName,
}

/// Minimal authenticated on-chain financial state (strictly integer lovelace).
pub type VaultDatum {
  state_version: Int,
  epoch: Int,
  initial_budget: Int,
  remaining_budget: Int,
}

/// Minting policy redeemer for the single-script multivalidator.
pub type MintRedeemer {
  InitVault
  BurnVault
}

/// Spending validator redeemer for vault state transitions.
pub type VaultRedeemer {
  Spend { declared_debit: Int }
  Deposit
  RenewBudget { new_budget: Int }
  Recover
}
