use aiken/collection/list
use cardano/address.{Credential, Script}
use cardano/transaction.{Transaction}
use contracts_library/authorization.{is_authorized}
use financial_firewall/types.{FirewallConfig}

/// Enforce pairwise independence among the three security roles.
pub fn authorities_are_independent(config: FirewallConfig) -> Bool {
  config.operator != config.renewal_authority && config.operator != config.recovery_authority && config.renewal_authority != config.recovery_authority
}

/// Delegate role verification to ContractsLibrary's pluggable authorization
/// primitive (`VerificationKey` via `extra_signatories`, or `Script` via
/// withdraw-0).
pub fn is_role_authorized(role: Credential, tx: Transaction) -> Bool {
  is_authorized(role, tx.extra_signatories, tx.withdrawals)
}

/// Authorize capital deposits for any of the three protocol roles, preventing
/// third-party UTxO contention griefing while keeping funding flexible.
pub fn is_any_protocol_role_authorized(
  config: FirewallConfig,
  tx: Transaction,
) -> Bool {
  is_role_authorized(config.operator, tx) || is_role_authorized(
    config.renewal_authority,
    tx,
  ) || is_role_authorized(config.recovery_authority, tx)
}

/// Allow withdrawals only when strictly zero-lovelace withdraw-0 invocations
/// belonging to one of the configured script credentials. When all roles are
/// `VerificationKey`, `tx.withdrawals` must be empty.
pub fn withdrawals_are_clean(config: FirewallConfig, tx: Transaction) -> Bool {
  list.all(
    tx.withdrawals,
    fn(entry) {
      let Pair(cred, amount) = entry
      when cred is {
        Script(_) ->
          amount == 0 && (
            cred == config.operator || cred == config.renewal_authority || cred == config.recovery_authority
          )
        _ -> False
      }
    },
  )
}
