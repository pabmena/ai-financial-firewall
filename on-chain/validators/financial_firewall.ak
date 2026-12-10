use aiken/collection/list
use cardano/address.{Script}
use cardano/assets.{PolicyId, add, from_asset, from_lovelace}
use cardano/certificate.{RegisterCredential}
use cardano/script_context.{ScriptContext, Withdrawing}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction, placeholder,
}
use financial_firewall/accounting.{
  validate_deposit_accounting, validate_init_datum,
  validate_recovery_conservation, validate_renewal_accounting,
  validate_spend_accounting,
}
use financial_firewall/auth.{
  authorities_are_independent, is_any_protocol_role_authorized,
  is_role_authorized,
}
use financial_firewall/state.{
  check_tx_hygiene, count_script_inputs, count_script_outputs,
  expect_inline_vault_datum, find_single_vault_output, is_valid_datum,
  is_valid_vault_value, is_vault_address,
}
use financial_firewall/test_helpers.{
  ada, attacker_address, auth_script_hash, base_deposit_tx, base_init_tx,
  base_recover_tx, base_renewal_tx, base_spend_tx, default_config,
  external_fee_ref, make_datum, make_pub_input, make_pub_output,
  make_vault_input, make_vault_output, operator_vkh, recipient_address,
  recovery_dest_address, recovery_vkh, renewal_vkh, test_fake_policy,
  test_vault_policy, test_vault_token, vault_address, vault_address_with_stake,
  vault_input_ref,
}
use financial_firewall/types.{
  BurnVault, Deposit, FirewallConfig, InitVault, MintRedeemer, Recover,
  RenewBudget, Spend, VaultDatum, VaultRedeemer,
}
use helpers.{mock_output_reference, with_settings}
use protocol_settings

/// AI Financial Firewall (C11 V4) — Single-Script Plutus V3 Multivalidator.
///
/// Combines the one-shot state NFT policy (`mint`) and the compromise-resilient
/// treasury vault state machine (`spend`) under one script hash so policy ID
/// equals script hash with zero circular dependency.
validator financial_firewall(config: FirewallConfig) {
  mint(rdmr: MintRedeemer, own_policy: PolicyId, tx: Transaction) {
    expect check_tx_hygiene(config, tx)
    when rdmr is {
      InitVault -> {
        expect authorities_are_independent(config)
        expect config.state_token_name != #""
        expect is_role_authorized(config.renewal_authority, tx)
        expect count_script_inputs(tx.inputs, own_policy) == 0
        expect Some(_) = transaction.find_input(tx.inputs, config.seed_utxo)
        expect
          tx.mint == assets.from_asset(own_policy, config.state_token_name, 1)
        let vault_out = find_single_vault_output(tx.outputs, own_policy)
        expect
          is_valid_vault_value(
            vault_out.value,
            own_policy,
            config.state_token_name,
          )
        let init_datum = expect_inline_vault_datum(vault_out)
        validate_init_datum(init_datum)
      }

      BurnVault -> {
        expect is_role_authorized(config.recovery_authority, tx)
        expect
          tx.mint == assets.from_asset(own_policy, config.state_token_name, -1)
        expect count_script_inputs(tx.inputs, own_policy) == 1
        expect Some(_) =
          list.find(
            tx.inputs,
            fn(input) {
              is_vault_address(input.output.address, own_policy) && is_valid_vault_value(
                input.output.value,
                own_policy,
                config.state_token_name,
              )
            },
          )
        True
      }
    }
  }

  spend(
    datum_opt: Option<VaultDatum>,
    rdmr: VaultRedeemer,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(datum) = datum_opt
    expect is_valid_datum(datum)
    expect check_tx_hygiene(config, tx)
    expect Some(own_input) = transaction.find_input(tx.inputs, own_ref)
    expect Script(own_policy) = own_input.output.address.payment_credential
    expect is_vault_address(own_input.output.address, own_policy)
    expect
      is_valid_vault_value(
        own_input.output.value,
        own_policy,
        config.state_token_name,
      )
    expect count_script_inputs(tx.inputs, own_policy) == 1

    let vault_in_lovelace = assets.lovelace_of(own_input.output.value)

    when rdmr is {
      Spend { declared_debit } -> {
        expect is_role_authorized(config.operator, tx)
        let settings =
          protocol_settings.read(
            tx,
            config.settings_policy,
            config.settings_token_name,
          )
        expect !settings.pause_protocol
        expect assets.is_zero(tx.mint)
        let cont = find_single_vault_output(tx.outputs, own_policy)
        expect
          is_valid_vault_value(cont.value, own_policy, config.state_token_name)
        let next_datum = expect_inline_vault_datum(cont)
        validate_spend_accounting(
          vault_in_lovelace,
          assets.lovelace_of(cont.value),
          datum,
          next_datum,
          declared_debit,
        )
      }

      Deposit -> {
        expect is_any_protocol_role_authorized(config, tx)
        expect assets.is_zero(tx.mint)
        let cont = find_single_vault_output(tx.outputs, own_policy)
        expect
          is_valid_vault_value(cont.value, own_policy, config.state_token_name)
        let next_datum = expect_inline_vault_datum(cont)
        validate_deposit_accounting(
          vault_in_lovelace,
          assets.lovelace_of(cont.value),
          datum,
          next_datum,
        )
      }

      RenewBudget { new_budget } -> {
        expect is_role_authorized(config.renewal_authority, tx)
        expect assets.is_zero(tx.mint)
        let cont = find_single_vault_output(tx.outputs, own_policy)
        expect
          is_valid_vault_value(cont.value, own_policy, config.state_token_name)
        let next_datum = expect_inline_vault_datum(cont)
        validate_renewal_accounting(
          vault_in_lovelace,
          assets.lovelace_of(cont.value),
          datum,
          next_datum,
          new_budget,
        )
      }

      Recover -> {
        expect is_role_authorized(config.recovery_authority, tx)
        expect
          tx.mint == assets.from_asset(own_policy, config.state_token_name, -1)
        expect count_script_outputs(tx.outputs, own_policy) == 0
        validate_recovery_conservation(
          own_ref,
          tx.inputs,
          tx.outputs,
          config.recovery_destination,
        )
      }
    }
  }

  else(_) {
    fail
  }
}

// ==============================================================================
// RUN005 ACCEPTANCE & ADVERSARIAL TEST SUITE (CP001 - CP039)
// ==============================================================================

test cp001_authorized_initialize() {
  let tx = base_init_tx(1000 * ada, 100 * ada)
  financial_firewall.mint(default_config(), InitVault, test_vault_policy, tx)
}

test cp002_unauthorized_initialize_by_operator() fail {
  let tx =
    Transaction {
      ..base_init_tx(1000 * ada, 100 * ada),
      extra_signatories: [operator_vkh],
    }
  financial_firewall.mint(default_config(), InitVault, test_vault_policy, tx)
}

test cp003a_invalid_initial_budget_zero() fail {
  let tx = base_init_tx(1000 * ada, 0)
  financial_firewall.mint(default_config(), InitVault, test_vault_policy, tx)
}

test cp003b_invalid_initial_remaining_mismatch() fail {
  let bad_datum = make_datum(1, 100 * ada, 80 * ada)
  let tx =
    Transaction {
      ..base_init_tx(1000 * ada, 100 * ada),
      outputs: [make_vault_output(1000 * ada, bad_datum)],
    }
  financial_firewall.mint(default_config(), InitVault, test_vault_policy, tx)
}

test cp004_non_independent_authorities() fail {
  let cfg = default_config()
  let bad_cfg = FirewallConfig { ..cfg, renewal_authority: cfg.operator }
  let tx = base_init_tx(1000 * ada, 100 * ada)
  financial_firewall.mint(bad_cfg, InitVault, test_vault_policy, tx)
}

test cp005_valid_single_nft_mint() {
  let tx = base_init_tx(1000 * ada, 100 * ada)
  financial_firewall.mint(default_config(), InitVault, test_vault_policy, tx)
}

test cp006_multiple_nft_mint() fail {
  let tx =
    Transaction {
      ..base_init_tx(1000 * ada, 100 * ada),
      mint: from_asset(test_vault_policy, test_vault_token, 2),
    }
  financial_firewall.mint(default_config(), InitVault, test_vault_policy, tx)
}

test cp007_remint_without_seed_utxo() fail {
  let tx =
    Transaction {
      ..base_init_tx(1000 * ada, 100 * ada),
      inputs: [
        make_pub_input(mock_output_reference(77), renewal_vkh, 1005 * ada),
      ],
    }
  financial_firewall.mint(default_config(), InitVault, test_vault_policy, tx)
}

test cp008_fake_state_utxo_without_nft() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let fake_input =
    Input {
      output_reference: vault_input_ref(),
      output: Output {
        address: vault_address(),
        value: from_lovelace(1000 * ada),
        datum: InlineDatum(datum),
        reference_script: None,
      },
    }
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      inputs: [
        fake_input,
        make_pub_input(external_fee_ref(), operator_vkh, 5 * ada),
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp009a_invalid_datum_wrong_version() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let bad_next =
    VaultDatum {
      state_version: 2,
      epoch: 1,
      initial_budget: 100 * ada,
      remaining_budget: 60 * ada,
    }
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      outputs: [
        make_vault_output(960 * ada, bad_next),
        make_pub_output(recipient_address(), 40 * ada),
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp009b_invalid_datum_non_inline() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let bad_cont =
    Output {
      ..make_vault_output(960 * ada, make_datum(1, 100 * ada, 60 * ada)),
      datum: NoDatum,
    }
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      outputs: [bad_cont, make_pub_output(recipient_address(), 40 * ada)],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp010_authorized_spend_within_budget() {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let tx = base_spend_tx(1000 * ada, 40 * ada, datum)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp011_spend_exact_remaining_budget() {
  let datum = make_datum(1, 100 * ada, 25 * ada)
  let tx = base_spend_tx(925 * ada, 25 * ada, datum)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 25 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp012_spend_exceeding_budget() fail {
  let datum = make_datum(1, 100 * ada, 25 * ada)
  let next_datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..base_spend_tx(925 * ada, 25 * ada, datum),
      outputs: [
        make_vault_output(895 * ada, next_datum),
        make_pub_output(recipient_address(), 30 * ada),
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 30 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp013_spend_when_budget_exhausted() fail {
  let datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..placeholder,
      inputs: [
        make_vault_input(vault_input_ref(), 900 * ada, datum),
        make_pub_input(external_fee_ref(), operator_vkh, 5 * ada),
      ],
      outputs: [
        make_vault_output(899 * ada, datum),
        make_pub_output(recipient_address(), 1 * ada),
      ],
      fee: 1 * ada,
      extra_signatories: [operator_vkh],
    }
      |> with_settings(False)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 1 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp014_spend_without_operator_signature() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      extra_signatories: [],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp015_spend_inconsistent_declared_debit() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let tx = base_spend_tx(1000 * ada, 40 * ada, datum)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 10 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp016_spend_preserves_state_and_nft() {
  let datum = make_datum(1, 100 * ada, 60 * ada)
  let tx = base_spend_tx(960 * ada, 35 * ada, datum)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 35 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp017_spend_nft_substitution() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let fake_cont =
    Output {
      address: vault_address(),
      value: from_lovelace(960 * ada)
        |> add(test_fake_policy, test_vault_token, 1),
      datum: InlineDatum(make_datum(1, 100 * ada, 60 * ada)),
      reference_script: None,
    }
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      outputs: [fake_cont, make_pub_output(recipient_address(), 40 * ada)],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp018_spend_multiple_continuations() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let next_datum = make_datum(1, 100 * ada, 60 * ada)
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      outputs: [
        make_vault_output(960 * ada, next_datum),
        Output {
          address: vault_address(),
          value: from_lovelace(2 * ada),
          datum: InlineDatum(next_datum),
          reference_script: None,
        },
        make_pub_output(recipient_address(), 38 * ada),
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp019_spend_missing_continuation() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      outputs: [make_pub_output(recipient_address(), 1000 * ada)],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp020_spend_authority_or_address_modification() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let hijacked_cont =
    Output {
      ..make_vault_output(960 * ada, make_datum(1, 100 * ada, 60 * ada)),
      address: vault_address_with_stake(),
    }
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      outputs: [hijacked_cont, make_pub_output(recipient_address(), 40 * ada)],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp021_authorized_renewal() {
  let datum = make_datum(1, 100 * ada, 0)
  let tx = base_renewal_tx(950 * ada, datum, 150 * ada)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    RenewBudget { new_budget: 150 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp022_renewal_by_operator_rejected() fail {
  let datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..base_renewal_tx(900 * ada, datum, 150 * ada),
      extra_signatories: [operator_vkh],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    RenewBudget { new_budget: 150 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp023_renewal_without_signature() fail {
  let datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..base_renewal_tx(900 * ada, datum, 150 * ada),
      extra_signatories: [],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    RenewBudget { new_budget: 150 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp024_renewal_with_implicit_withdrawal() fail {
  let datum = make_datum(1, 100 * ada, 0)
  let next_datum = make_datum(2, 150 * ada, 150 * ada)
  let tx =
    Transaction {
      ..base_renewal_tx(900 * ada, datum, 150 * ada),
      outputs: [
        make_vault_output(850 * ada, next_datum),
        make_pub_output(attacker_address(), 50 * ada),
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    RenewBudget { new_budget: 150 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp025_valid_deposit() {
  let datum = make_datum(1, 100 * ada, 0)
  let tx = base_deposit_tx(900 * ada, 50 * ada, datum, operator_vkh)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Deposit,
    vault_input_ref(),
    tx,
  )
}

test cp026_deposit_attempting_budget_increase() fail {
  let datum = make_datum(1, 100 * ada, 0)
  let inflated_datum = make_datum(1, 100 * ada, 50 * ada)
  let tx =
    Transaction {
      ..base_deposit_tx(900 * ada, 50 * ada, datum, operator_vkh),
      outputs: [make_vault_output(950 * ada, inflated_datum)],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Deposit,
    vault_input_ref(),
    tx,
  )
}

test cp027_valid_recovery_external_fee() {
  let datum = make_datum(2, 150 * ada, 100 * ada)
  let tx = base_recover_tx(900 * ada, datum)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Recover,
    vault_input_ref(),
    tx,
  ) && financial_firewall.mint(
    default_config(),
    BurnVault,
    test_vault_policy,
    tx,
  )
}

test cp028_recovery_by_operator_rejected() fail {
  let datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..base_recover_tx(900 * ada, datum),
      extra_signatories: [operator_vkh],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Recover,
    vault_input_ref(),
    tx,
  )
}

test cp029_recovery_to_unauthorized_destination() fail {
  let datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..base_recover_tx(900 * ada, datum),
      outputs: [
        make_pub_output(recovery_dest_address(), 899 * ada),
        make_pub_output(attacker_address(), 1 * ada),
        make_pub_output(address.from_verification_key(recovery_vkh), 5 * ada),
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Recover,
    vault_input_ref(),
    tx,
  )
}

test cp030_recovery_when_budget_exhausted_and_settings_paused() {
  let datum = make_datum(1, 100 * ada, 0)
  // Settings is paused AND recovery still succeeds without depending on Settings
  let tx = base_recover_tx(900 * ada, datum) |> with_settings(True)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Recover,
    vault_input_ref(),
    tx,
  ) && financial_firewall.mint(
    default_config(),
    BurnVault,
    test_vault_policy,
    tx,
  )
}

test cp031a_unauthorized_burn_by_operator() fail {
  let datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..base_recover_tx(900 * ada, datum),
      extra_signatories: [operator_vkh],
    }
  financial_firewall.mint(default_config(), BurnVault, test_vault_policy, tx)
}

test cp031b_burn_without_vault_input() fail {
  let tx =
    Transaction {
      ..placeholder,
      inputs: [make_pub_input(external_fee_ref(), recovery_vkh, 5 * ada)],
      mint: from_asset(test_vault_policy, test_vault_token, -1),
      extra_signatories: [recovery_vkh],
    }
  financial_firewall.mint(default_config(), BurnVault, test_vault_policy, tx)
}

test cp032_closed_state_cannot_be_reinitialized_without_seed() fail {
  // After terminal recovery, seed_utxo is permanently spent; re-init without it fails
  let tx =
    Transaction {
      ..base_init_tx(900 * ada, 100 * ada),
      inputs: [
        make_pub_input(mock_output_reference(99), renewal_vkh, 905 * ada),
      ],
    }
  financial_firewall.mint(default_config(), InitVault, test_vault_policy, tx)
}

test cp033_vault_paid_fee_counted_against_maob() {
  // 98 ADA recipient + 2 ADA fee paid by vault = 100 ADA net vault debit == 100 ADA MAOB
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let next_datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..placeholder,
      inputs: [make_vault_input(vault_input_ref(), 1000 * ada, datum)],
      outputs: [
        make_vault_output(900 * ada, next_datum),
        make_pub_output(recipient_address(), 98 * ada),
      ],
      fee: 2 * ada,
      extra_signatories: [operator_vkh],
    }
      |> with_settings(False)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 100 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp033b_vault_paid_fee_exceeding_maob_rejected() fail {
  // 99 ADA recipient + 2 ADA vault fee = 101 ADA debit > 100 ADA MAOB
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let next_datum = make_datum(1, 100 * ada, 0)
  let tx =
    Transaction {
      ..placeholder,
      inputs: [make_vault_input(vault_input_ref(), 1000 * ada, datum)],
      outputs: [
        make_vault_output(899 * ada, next_datum),
        make_pub_output(recipient_address(), 99 * ada),
      ],
      fee: 2 * ada,
      extra_signatories: [operator_vkh],
    }
      |> with_settings(False)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 101 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp034_double_satisfaction_multiple_script_inputs() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let second_vault_in =
    make_vault_input(mock_output_reference(55), 500 * ada, datum)
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      inputs: [
        make_vault_input(vault_input_ref(), 1000 * ada, datum),
        second_vault_in,
        make_pub_input(external_fee_ref(), operator_vkh, 5 * ada),
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp035a_foreign_native_asset_in_vault_rejected() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let next_datum = make_datum(1, 100 * ada, 60 * ada)
  let polluted_cont =
    Output {
      ..make_vault_output(960 * ada, next_datum),
      value: make_vault_output(960 * ada, next_datum).value
        |> add(test_fake_policy, "FOREIGN", 1),
    }
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      outputs: [polluted_cont, make_pub_output(recipient_address(), 40 * ada)],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp035b_unsupported_certificate_hygiene_rejected() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      certificates: [
        RegisterCredential {
          credential: Script(test_vault_policy),
          deposit: Never,
        },
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp035c_unsupported_script_purpose_else_rejected() fail {
  financial_firewall.else(
    default_config(),
    ScriptContext {
      transaction: placeholder,
      redeemer: "",
      info: Withdrawing(Script(test_vault_policy)),
    },
  )
}

test cp036_hidden_outflow_understated_debit() fail {
  // Vault loses 50 ADA, attacker claims only 10 ADA debit and keeps remaining=90 ADA
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let forged_next = make_datum(1, 100 * ada, 90 * ada)
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 10 * ada, datum),
      outputs: [
        make_vault_output(950 * ada, forged_next),
        make_pub_output(recipient_address(), 10 * ada),
        make_pub_output(attacker_address(), 40 * ada),
      ],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 10 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp037a_contracts_library_settings_pause_blocks_spend() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let tx = base_spend_tx(1000 * ada, 40 * ada, datum) |> with_settings(True)
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp037b_contracts_library_missing_settings_blocks_spend() fail {
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      reference_inputs: [],
    }
  financial_firewall.spend(
    default_config(),
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp037c_contracts_library_script_credential_withdraw0_auth() {
  // Proves contracts_library/authorization.is_authorized supports Script credentials (withdraw-0)
  let cfg =
    FirewallConfig { ..default_config(), operator: Script(auth_script_hash) }
  let datum = make_datum(1, 100 * ada, 100 * ada)
  let tx =
    Transaction {
      ..base_spend_tx(1000 * ada, 40 * ada, datum),
      extra_signatories: [],
      withdrawals: [Pair(Script(auth_script_hash), 0)],
    }
  financial_firewall.spend(
    cfg,
    Some(datum),
    Spend { declared_debit: 40 * ada },
    vault_input_ref(),
    tx,
  )
}

test cp039_deterministic_multi_step_epoch_reconciliation() {
  let cfg = default_config()
  // Step 1: Initialize 1000 ADA / 100 ADA MAOB
  let d0 = make_datum(1, 100 * ada, 100 * ada)
  let ok_init =
    financial_firewall.mint(
      cfg,
      InitVault,
      test_vault_policy,
      base_init_tx(1000 * ada, 100 * ada),
    )
  // Step 2: Spend 40 ADA -> 960 ADA / remaining 60 ADA
  let d1 = make_datum(1, 100 * ada, 60 * ada)
  let ok_s1 =
    financial_firewall.spend(
      cfg,
      Some(d0),
      Spend { declared_debit: 40 * ada },
      vault_input_ref(),
      base_spend_tx(1000 * ada, 40 * ada, d0),
    )
  // Step 3: Spend 35 ADA -> 925 ADA / remaining 25 ADA
  let d2 = make_datum(1, 100 * ada, 25 * ada)
  let ok_s2 =
    financial_firewall.spend(
      cfg,
      Some(d1),
      Spend { declared_debit: 35 * ada },
      vault_input_ref(),
      base_spend_tx(960 * ada, 35 * ada, d1),
    )
  // Step 4: Spend 25 ADA -> 900 ADA / remaining 0 ADA
  let d3 = make_datum(1, 100 * ada, 0)
  let ok_s3 =
    financial_firewall.spend(
      cfg,
      Some(d2),
      Spend { declared_debit: 25 * ada },
      vault_input_ref(),
      base_spend_tx(925 * ada, 25 * ada, d2),
    )
  // Step 5: Deposit 50 ADA -> 950 ADA / remaining STILL 0 ADA
  let ok_dep =
    financial_firewall.spend(
      cfg,
      Some(d3),
      Deposit,
      vault_input_ref(),
      base_deposit_tx(900 * ada, 50 * ada, d3, operator_vkh),
    )
  // Step 6: Renew Epoch 2 (80 ADA MAOB) -> 950 ADA / remaining 80 ADA
  let d4 = make_datum(2, 80 * ada, 80 * ada)
  let ok_ren =
    financial_firewall.spend(
      cfg,
      Some(d3),
      RenewBudget { new_budget: 80 * ada },
      vault_input_ref(),
      base_renewal_tx(950 * ada, d3, 80 * ada),
    )
  // Step 7: Spend 20 ADA in Epoch 2 -> 930 ADA / remaining 60 ADA
  let d5 = make_datum(2, 80 * ada, 60 * ada)
  let ok_s4 =
    financial_firewall.spend(
      cfg,
      Some(d4),
      Spend { declared_debit: 20 * ada },
      vault_input_ref(),
      base_spend_tx(950 * ada, 20 * ada, d4),
    )
  // Step 8: Terminal Recovery of 930 ADA
  let rec_tx = base_recover_tx(930 * ada, d5)
  let ok_rec =
    financial_firewall.spend(cfg, Some(d5), Recover, vault_input_ref(), rec_tx) && financial_firewall.mint(
      cfg,
      BurnVault,
      test_vault_policy,
      rec_tx,
    )
  ok_init && ok_s1 && ok_s2 && ok_s3 && ok_dep && ok_ren && ok_s4 && ok_rec
}
