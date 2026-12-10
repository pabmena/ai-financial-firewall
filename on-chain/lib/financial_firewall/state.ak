use aiken/collection/list
use cardano/address.{Address, Script}
use cardano/assets.{AssetName, Assets, PolicyId}
use cardano/transaction.{InlineDatum, Input, Output, Transaction}
use financial_firewall/auth.{withdrawals_are_clean}
use financial_firewall/types.{FirewallConfig, VaultDatum, state_version}

/// Validate `VaultDatum` structural and INV01 bounds.
pub fn is_valid_datum(datum: VaultDatum) -> Bool {
  datum.state_version == state_version && datum.epoch >= 1 && datum.initial_budget > 0 && datum.remaining_budget >= 0 && datum.remaining_budget <= datum.initial_budget
}

/// Vault UTxO must hold positive lovelace plus exactly 1 unit of the authentic
/// state NFT and zero foreign native tokens.
pub fn is_valid_vault_value(
  value: Assets,
  own_policy: PolicyId,
  state_token_name: AssetName,
) -> Bool {
  assets.lovelace_of(value) > 0 && assets.without_lovelace(value) == assets.from_asset(
    own_policy,
    state_token_name,
    1,
  )
}

/// Strictly ADA-only value (positive lovelace, no native assets).
pub fn is_ada_only(value: Assets) -> Bool {
  assets.lovelace_of(value) > 0 && assets.is_zero(
    assets.without_lovelace(value),
  )
}

/// Enterprise script address with no staking credential attached.
pub fn is_vault_address(addr: Address, own_policy: PolicyId) -> Bool {
  addr == Address { payment_credential: Script(own_policy), stake_credential: None }
}

/// Block unsupported certificates, governance actions, treasury donations, and
/// arbitrary reward withdrawals.
pub fn check_tx_hygiene(config: FirewallConfig, tx: Transaction) -> Bool {
  tx.certificates == [] && tx.proposal_procedures == [] && tx.votes == [] && tx.treasury_donation == None && withdrawals_are_clean(
    config,
    tx,
  )
}

/// Count how many transaction inputs belong to this vault script.
pub fn count_script_inputs(inputs: List<Input>, own_policy: PolicyId) -> Int {
  list.count(
    inputs,
    fn(input) { input.output.address.payment_credential == Script(own_policy) },
  )
}

/// Count how many transaction outputs are sent to this vault script.
pub fn count_script_outputs(outputs: List<Output>, own_policy: PolicyId) -> Int {
  list.count(
    outputs,
    fn(output) { output.address.payment_credential == Script(own_policy) },
  )
}

/// Locate the single continuing vault output and enforce exact enterprise
/// script address and absence of attached reference script.
pub fn find_single_vault_output(
  outputs: List<Output>,
  own_policy: PolicyId,
) -> Output {
  let script_outputs =
    list.filter(
      outputs,
      fn(output) { output.address.payment_credential == Script(own_policy) },
    )
  expect [single_output] = script_outputs
  expect is_vault_address(single_output.address, own_policy)
  expect single_output.reference_script == None
  single_output
}

/// Decode and validate the inline `VaultDatum` carried by a vault output.
pub fn expect_inline_vault_datum(output: Output) -> VaultDatum {
  expect InlineDatum(raw_datum) = output.datum
  expect datum: VaultDatum = raw_datum
  expect is_valid_datum(datum)
  datum
}
