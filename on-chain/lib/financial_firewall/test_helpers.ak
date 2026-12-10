use cardano/address.{Address, Inline, Script, VerificationKey}
use cardano/assets.{Assets, add, from_asset, from_lovelace}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction, placeholder,
}
use financial_firewall/types.{FirewallConfig, VaultDatum, state_version}
use helpers.{
  mock_output_reference, test_settings_policy, test_settings_token_name,
  with_settings,
}

pub const test_vault_policy =
  #"22222222222222222222222222222222222222222222222222222222"

pub const test_fake_policy =
  #"99999999999999999999999999999999999999999999999999999999"

pub const test_vault_token = "AFF_VAULT"

pub const operator_vkh =
  #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

pub const renewal_vkh =
  #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

pub const recovery_vkh =
  #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

pub const recovery_dest_vkh =
  #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

pub const recipient_vkh =
  #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

pub const attacker_vkh =
  #"ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

pub const auth_script_hash =
  #"33333333333333333333333333333333333333333333333333333333"

pub const ada: Int = 1_000_000

pub fn default_seed_ref() -> OutputReference {
  mock_output_reference(0)
}

pub fn vault_input_ref() -> OutputReference {
  mock_output_reference(1)
}

pub fn external_fee_ref() -> OutputReference {
  mock_output_reference(2)
}

pub fn vault_address() -> Address {
  Address { payment_credential: Script(test_vault_policy), stake_credential: None }
}

pub fn vault_address_with_stake() -> Address {
  Address {
    payment_credential: Script(test_vault_policy),
    stake_credential: Some(Inline(VerificationKey(attacker_vkh))),
  }
}

pub fn recovery_dest_address() -> Address {
  address.from_verification_key(recovery_dest_vkh)
}

pub fn recipient_address() -> Address {
  address.from_verification_key(recipient_vkh)
}

pub fn attacker_address() -> Address {
  address.from_verification_key(attacker_vkh)
}

pub fn default_config() -> FirewallConfig {
  FirewallConfig {
    seed_utxo: default_seed_ref(),
    state_token_name: test_vault_token,
    operator: VerificationKey(operator_vkh),
    renewal_authority: VerificationKey(renewal_vkh),
    recovery_authority: VerificationKey(recovery_vkh),
    recovery_destination: recovery_dest_address(),
    settings_policy: test_settings_policy,
    settings_token_name: test_settings_token_name,
  }
}

pub fn vault_value(lovelace: Int) -> Assets {
  from_lovelace(lovelace) |> add(test_vault_policy, test_vault_token, 1)
}

pub fn make_datum(
  epoch: Int,
  initial_budget: Int,
  remaining_budget: Int,
) -> VaultDatum {
  VaultDatum { state_version, epoch, initial_budget, remaining_budget }
}

pub fn make_vault_output(lovelace: Int, datum: VaultDatum) -> Output {
  Output {
    address: vault_address(),
    value: vault_value(lovelace),
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

pub fn make_vault_input(
  ref: OutputReference,
  lovelace: Int,
  datum: VaultDatum,
) -> Input {
  Input { output_reference: ref, output: make_vault_output(lovelace, datum) }
}

pub fn make_pub_input(
  ref: OutputReference,
  vkh: ByteArray,
  lovelace: Int,
) -> Input {
  Input {
    output_reference: ref,
    output: Output {
      address: address.from_verification_key(vkh),
      value: from_lovelace(lovelace),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

pub fn make_pub_output(addr: Address, lovelace: Int) -> Output {
  Output {
    address: addr,
    value: from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

pub fn base_init_tx(capital: Int, maob: Int) -> Transaction {
  let init_datum = make_datum(1, maob, maob)
  Transaction {
    ..placeholder,
    inputs: [make_pub_input(default_seed_ref(), renewal_vkh, capital + 5 * ada)],
    outputs: [
      make_vault_output(capital, init_datum),
      make_pub_output(address.from_verification_key(renewal_vkh), 4 * ada),
    ],
    fee: 1 * ada,
    mint: from_asset(test_vault_policy, test_vault_token, 1),
    extra_signatories: [renewal_vkh],
  }
}

pub fn base_spend_tx(
  in_capital: Int,
  debit: Int,
  prev_datum: VaultDatum,
) -> Transaction {
  let next_datum =
    VaultDatum {
      ..prev_datum,
      remaining_budget: prev_datum.remaining_budget - debit,
    }
  Transaction {
    ..placeholder,
    inputs: [
      make_vault_input(vault_input_ref(), in_capital, prev_datum),
      make_pub_input(external_fee_ref(), operator_vkh, 5 * ada),
    ],
    outputs: [
      make_vault_output(in_capital - debit, next_datum),
      make_pub_output(recipient_address(), debit),
      make_pub_output(address.from_verification_key(operator_vkh), 4 * ada),
    ],
    fee: 1 * ada,
    extra_signatories: [operator_vkh],
  }
    |> with_settings(False)
}

pub fn base_deposit_tx(
  in_capital: Int,
  deposit_amount: Int,
  datum: VaultDatum,
  signer: ByteArray,
) -> Transaction {
  Transaction {
    ..placeholder,
    inputs: [
      make_vault_input(vault_input_ref(), in_capital, datum),
      make_pub_input(external_fee_ref(), signer, deposit_amount + 5 * ada),
    ],
    outputs: [
      make_vault_output(in_capital + deposit_amount, datum),
      make_pub_output(address.from_verification_key(signer), 4 * ada),
    ],
    fee: 1 * ada,
    extra_signatories: [signer],
  }
}

pub fn base_renewal_tx(
  in_capital: Int,
  prev_datum: VaultDatum,
  new_budget: Int,
) -> Transaction {
  let next_datum = make_datum(prev_datum.epoch + 1, new_budget, new_budget)
  Transaction {
    ..placeholder,
    inputs: [
      make_vault_input(vault_input_ref(), in_capital, prev_datum),
      make_pub_input(external_fee_ref(), renewal_vkh, 5 * ada),
    ],
    outputs: [
      make_vault_output(in_capital, next_datum),
      make_pub_output(address.from_verification_key(renewal_vkh), 4 * ada),
    ],
    fee: 1 * ada,
    extra_signatories: [renewal_vkh],
  }
}

pub fn base_recover_tx(in_capital: Int, prev_datum: VaultDatum) -> Transaction {
  Transaction {
    ..placeholder,
    inputs: [
      make_vault_input(vault_input_ref(), in_capital, prev_datum),
      make_pub_input(external_fee_ref(), recovery_vkh, 5 * ada),
    ],
    outputs: [
      make_pub_output(recovery_dest_address(), in_capital),
      make_pub_output(address.from_verification_key(recovery_vkh), 4 * ada),
    ],
    fee: 1 * ada,
    mint: from_asset(test_vault_policy, test_vault_token, -1),
    extra_signatories: [recovery_vkh],
  }
}
