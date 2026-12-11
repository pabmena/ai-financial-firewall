use aiken/collection/list
use aiken/fuzz
use cardano/address.{Address, VerificationKey}
use cardano/assets.{from_lovelace}
use cardano/transaction.{Input, NoDatum, Output, OutputReference}
use financial_firewall/accounting.{
  validate_deposit_accounting, validate_init_datum,
  validate_recovery_conservation, validate_renewal_accounting,
  validate_spend_accounting,
}
use financial_firewall/auth.{authorities_are_independent}
use financial_firewall/state.{is_valid_datum}
use financial_firewall/types.{FirewallConfig, VaultDatum, state_version}

const max_ada_supply_lovelace: Int = 45_000_000_000_000_000

fn mk_addr(tag: ByteArray) -> Address {
  Address { payment_credential: VerificationKey(tag), stake_credential: None }
}

fn mk_ref(idx: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"1111111111111111111111111111111111111111111111111111111111111111",
    output_index: idx,
  }
}

fn mk_input(idx: Int, addr: Address, lovelace: Int) -> Input {
  Input {
    output_reference: mk_ref(idx),
    output: Output {
      address: addr,
      value: from_lovelace(lovelace),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

fn mk_output(addr: Address, lovelace: Int) -> Output {
  Output {
    address: addr,
    value: from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

/// PROP01 — INV01: Valid VaultDatum bounds accepted; any out-of-bounds field rejected.
test prop01_inv01_valid_datum_bounds(
  params via fuzz.tuple4(
    fuzz.int_between(0, 3),
    fuzz.int_between(-5, 1000),
    fuzz.int_between(-1_000_000, 10_000_000_000),
    fuzz.int_between(-1_000_000, 10_000_000_000),
  ),
) {
  let (ver, epoch, init_b, rem_b) = params
  let d =
    VaultDatum {
      state_version: ver,
      epoch,
      initial_budget: init_b,
      remaining_budget: rem_b,
    }
  let expected =
    ver == state_version && epoch >= 1 && init_b > 0 && rem_b >= 0 && rem_b <= init_b
  fuzz.label_when(expected, @"valid_datum", @"invalid_datum")
  is_valid_datum(d) == expected
}

/// PROP02 — INV02: Any Spend with 1 <= debit <= remaining_budget < capital succeeds iff
/// declared_debit == actual_debit and next datum deducts exact debit.
test prop02_inv02_valid_spend_debit_exact(
  params via fuzz.tuple4(
    fuzz.int_between(1, 500),
    fuzz.int_between(1_000_000, 500_000_000_000),
    fuzz.int_between(1, 500_000_000_000),
    fuzz.int_between(1, 500_000_000_000),
  ),
) {
  let (epoch, init_b, raw_rem, raw_debit) = params
  let rem_b = raw_rem % init_b + 1
  let debit = raw_debit % rem_b + 1
  let vault_in = debit + 2_000_000
  let vault_out = vault_in - debit
  let prev =
    VaultDatum {
      state_version,
      epoch,
      initial_budget: init_b,
      remaining_budget: rem_b,
    }
  let next = VaultDatum { ..prev, remaining_budget: rem_b - debit }
  fuzz.label_when(debit == rem_b, @"exact_exhaustion", @"partial_spend")
  validate_spend_accounting(vault_in, vault_out, prev, next, debit)
}

/// PROP03 — INV02/INV03: Exceeding remaining_budget by >= 1 lovelace is ALWAYS rejected
/// even with huge vault capital and matching declared_debit.
test prop03_inv02_spend_exceeding_maob_rejected(
  params via fuzz.tuple3(
    fuzz.int_between(1, 100_000_000_000),
    fuzz.int_between(0, 100_000_000_000),
    fuzz.either(fuzz.constant(1), fuzz.int_between(2, 100_000_000)),
  ),
) {
  let (init_b, raw_rem, excess) = params
  let rem_b =
    if raw_rem > init_b {
      init_b
    } else {
      raw_rem
    }
  let debit = rem_b + excess
  let vault_in = debit + 10_000_000
  let vault_out = vault_in - debit
  let prev =
    VaultDatum {
      state_version,
      epoch: 1,
      initial_budget: init_b,
      remaining_budget: rem_b,
    }
  let next_zero = VaultDatum { ..prev, remaining_budget: 0 }
  let next_neg = VaultDatum { ..prev, remaining_budget: rem_b - debit }
  fuzz.label_when(excess == 1, @"plus_one_lovelace_boundary", @"larger_excess")
  !validate_spend_accounting(vault_in, vault_out, prev, next_zero, debit) && !validate_spend_accounting(
    vault_in,
    vault_out,
    prev,
    next_neg,
    debit,
  )
}

/// PROP04 — INV02: Non-positive debit (<= 0) or understated/overstated declared_debit
/// is ALWAYS rejected.
test prop04_inv02_nonpositive_or_mismatched_debit_rejected(
  params via fuzz.tuple3(
    fuzz.int_between(1_000_000, 100_000_000_000),
    fuzz.int_between(1, 1_000_000),
    fuzz.int_between(-1_000_000, 1_000_000),
  ),
) {
  let (rem_b, actual_debit, skew) = params
  let prev =
    VaultDatum {
      state_version,
      epoch: 1,
      initial_budget: rem_b,
      remaining_budget: rem_b,
    }
  let vault_in = rem_b + 50_000_000
  // Case A: zero or negative debit (vault_out >= vault_in)
  let non_positive_rejected =
    !validate_spend_accounting(
      vault_in,
      vault_in + actual_debit,
      prev,
      prev,
      -actual_debit,
    ) && !validate_spend_accounting(vault_in, vault_in, prev, prev, 0)
  // Case B: declared_debit != actual_debit
  let effective_skew =
    if skew == 0 {
      1
    } else {
      skew
    }
  let next = VaultDatum { ..prev, remaining_budget: rem_b - actual_debit }
  let mismatch_rejected =
    !validate_spend_accounting(
      vault_in,
      vault_in - actual_debit,
      prev,
      next,
      actual_debit + effective_skew,
    )
  non_positive_rejected && mismatch_rejected
}

/// PROP05 — INV03: Multi-step cumulative Spend sequence within a single epoch can
/// never extract more than initial_budget.
test prop05_inv03_cumulative_spend_bounded_by_maob(
  params via fuzz.tuple(
    fuzz.int_between(10_000_000, 500_000_000),
    fuzz.list_between(fuzz.int_between(1, 150_000_000), 1, 10),
  ),
) {
  let (initial_maob, debits) = params
  let start_cap = initial_maob + 1_000_000_000
  let init_datum =
    VaultDatum {
      state_version,
      epoch: 1,
      initial_budget: initial_maob,
      remaining_budget: initial_maob,
    }
  expect validate_init_datum(init_datum)
  let (final_cap, final_datum, total_spent, invariant_ok) =
    list.foldl(
      debits,
      (start_cap, init_datum, 0, True),
      fn(debit, acc) {
        let (cap, datum, spent, ok) = acc
        if debit <= datum.remaining_budget {
          let next_d =
            VaultDatum { ..datum, remaining_budget: datum.remaining_budget - debit }
          let step_ok =
            validate_spend_accounting(cap, cap - debit, datum, next_d, debit)
          (cap - debit, next_d, spent + debit, ok && step_ok)
        } else {
          let forged = VaultDatum { ..datum, remaining_budget: 0 }
          let rejected =
            !validate_spend_accounting(cap, cap - debit, datum, forged, debit)
          (cap, datum, spent, ok && rejected)
        }
      },
    )
  fuzz.label_when(final_datum.remaining_budget == 0, @"epoch_exhausted", @"epoch_partial")
  invariant_ok && total_spent <= initial_maob && final_datum.remaining_budget == initial_maob - total_spent && final_cap == start_cap - total_spent
}

/// PROP06 — INV04: Deposit strictly increases capital and NEVER regenerates MAOB or alters epoch.
test prop06_inv04_deposit_non_regenerating(
  params via fuzz.tuple4(
    fuzz.int_between(1, 50),
    fuzz.int_between(10_000_000, 500_000_000),
    fuzz.int_between(0, 500_000_000),
    fuzz.int_between(1, 500_000_000),
  ),
) {
  let (epoch, init_b, raw_rem, dep_amt) = params
  let rem_b =
    if raw_rem > init_b {
      init_b
    } else {
      raw_rem
    }
  let vault_in = 100_000_000
  let prev =
    VaultDatum {
      state_version,
      epoch,
      initial_budget: init_b,
      remaining_budget: rem_b,
    }
  let ok_valid =
    validate_deposit_accounting(vault_in, vault_in + dep_amt, prev, prev)
  let zero_dep_rejected =
    !validate_deposit_accounting(vault_in, vault_in, prev, prev)
  let inflated_rem =
    VaultDatum { ..prev, remaining_budget: rem_b + 1 }
  let regen_rejected =
    !validate_deposit_accounting(vault_in, vault_in + dep_amt, prev, inflated_rem)
  let epoch_altered = VaultDatum { ..prev, epoch: epoch + 1 }
  let epoch_rejected =
    !validate_deposit_accounting(vault_in, vault_in + dep_amt, prev, epoch_altered)
  ok_valid && zero_dep_rejected && regen_rejected && epoch_rejected
}

/// PROP07 — INV05: RenewBudget enforces epoch + 1, new_budget > 0, and zero implicit outflow.
test prop07_inv05_renewal_epoch_and_capital_preservation(
  params via fuzz.tuple4(
    fuzz.int_between(1, 1000),
    fuzz.int_between(1_000_000, 100_000_000_000),
    fuzz.int_between(1, 100_000_000_000),
    fuzz.int_between(0, 100_000_000),
  ),
) {
  let (epoch, vault_in, new_budget, topup) = params
  let prev =
    VaultDatum {
      state_version,
      epoch,
      initial_budget: 100_000_000,
      remaining_budget: 0,
    }
  let next_ok =
    VaultDatum {
      state_version,
      epoch: epoch + 1,
      initial_budget: new_budget,
      remaining_budget: new_budget,
    }
  let valid_pass =
    validate_renewal_accounting(
      vault_in,
      vault_in + topup,
      prev,
      next_ok,
      new_budget,
    )
  // Implicit withdrawal of even 1 lovelace must fail
  let outflow_rejected =
    !validate_renewal_accounting(
      vault_in,
      vault_in - 1,
      prev,
      next_ok,
      new_budget,
    )
  // Skipping epoch (+2) or keeping same epoch (+0) must fail
  let bad_epoch_skip = VaultDatum { ..next_ok, epoch: epoch + 2 }
  let bad_epoch_same = VaultDatum { ..next_ok, epoch }
  let epoch_guard =
    !validate_renewal_accounting(
      vault_in,
      vault_in,
      prev,
      bad_epoch_skip,
      new_budget,
    ) && !validate_renewal_accounting(
      vault_in,
      vault_in,
      prev,
      bad_epoch_same,
      new_budget,
    )
  // Non-positive new_budget must fail
  let zero_budget_rejected =
    !validate_renewal_accounting(
      vault_in,
      vault_in,
      prev,
      VaultDatum {
        state_version,
        epoch: epoch + 1,
        initial_budget: 0,
        remaining_budget: 0,
      },
      0,
    )
  valid_pass && outflow_rejected && epoch_guard && zero_budget_rejected
}

/// PROP08 — INV07: Vault-paid fees automatically consume MAOB and cannot bypass budget cap.
test prop08_inv07_vault_paid_fees_counted_against_maob(
  params via fuzz.tuple3(
    fuzz.int_between(5_000_000, 100_000_000),
    fuzz.int_between(1_000_000, 120_000_000),
    fuzz.int_between(170_000, 2_500_000),
  ),
) {
  let (maob, recipient_amt, fee) = params
  let total_debit = recipient_amt + fee
  let vault_in = total_debit + 50_000_000
  let vault_out = vault_in - total_debit
  let prev =
    VaultDatum {
      state_version,
      epoch: 1,
      initial_budget: maob,
      remaining_budget: maob,
    }
  let fits = total_debit <= maob
  fuzz.label_when(fits, @"recipient_plus_fee_fits", @"recipient_plus_fee_exceeds_maob")
  let next_rem =
    if fits {
      maob - total_debit
    } else {
      0
    }
  let next = VaultDatum { ..prev, remaining_budget: next_rem }
  validate_spend_accounting(vault_in, vault_out, prev, next, total_debit) == fits
}

/// PROP09 — INV09: Recovery conservation allows 0 lovelace diversion from vault_in
/// to any address other than recovery_destination.
test prop09_inv09_recovery_conservation_zero_diversion(
  params via fuzz.tuple4(
    fuzz.int_between(5_000_000, 10_000_000_000),
    fuzz.int_between(3_000_000, 100_000_000),
    fuzz.int_between(170_000, 2_000_000),
    fuzz.either(fuzz.constant(0), fuzz.int_between(1, 5_000_000)),
  ),
) {
  let (vault_in, ext_in, fee, diversion) = params
  let own_ref = mk_ref(0)
  let vault_addr = mk_addr(#"01010101010101010101010101010101010101010101010101010101")
  let dest_addr = mk_addr(#"02020202020202020202020202020202020202020202020202020202")
  let ext_addr = mk_addr(#"03030303030303030303030303030303030303030303030303030303")
  let attacker_addr = mk_addr(#"04040404040404040404040404040404040404040404040404040404")

  let inputs = [mk_input(0, vault_addr, vault_in), mk_input(1, ext_addr, ext_in)]
  let eff_div =
    if diversion >= vault_in {
      vault_in - 1
    } else {
      diversion
    }
  let recovered_out = vault_in - eff_div
  // Ledger conservation: vault_in + ext_in == recovered_out + change + attacker + fee
  // Here change = ext_in - fee, attacker = eff_div, so non_dest_out = ext_in - fee + eff_div
  // To test exact boundary of non_dest_out > ext_in, give attacker eff_div + fee when eff_div > 0
  let outputs =
    if eff_div == 0 {
      [mk_output(dest_addr, recovered_out), mk_output(ext_addr, ext_in - fee)]
    } else {
      [
        mk_output(dest_addr, vault_in - eff_div),
        mk_output(ext_addr, ext_in),
        mk_output(attacker_addr, eff_div),
      ]
    }
  let ok = validate_recovery_conservation(own_ref, inputs, outputs, dest_addr)
  fuzz.label_when(eff_div == 0, @"clean_recovery", @"diverted_recovery_rejected")
  if eff_div == 0 {
    ok
  } else {
    !ok
  }
}

/// PROP10 — INV08: Pairwise authority independence holds iff all 3 credentials are distinct.
test prop10_inv08_authority_pairwise_independence(
  params via fuzz.tuple3(
    fuzz.int_between(0, 3),
    fuzz.int_between(0, 3),
    fuzz.int_between(0, 3),
  ),
) {
  let (a, b, c) = params
  let keys =
    [
      #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    ]
  expect Some(ka) = list.at(keys, a)
  expect Some(kb) = list.at(keys, b)
  expect Some(kc) = list.at(keys, c)
  let cfg =
    FirewallConfig {
      seed_utxo: mk_ref(0),
      state_token_name: "AFF_VAULT",
      operator: VerificationKey(ka),
      renewal_authority: VerificationKey(kb),
      recovery_authority: VerificationKey(kc),
      recovery_destination: mk_addr(kc),
      settings_policy: #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      settings_token_name: "settings",
    }
  let expected = a != b && a != c && b != c
  fuzz.label_when(expected, @"independent_3_roles", @"colliding_roles_rejected")
  authorities_are_independent(cfg) == expected
}

/// PROP11 — Arbitrary-precision integer safety beyond 64-bit bounds (up to 45B ADA supply+).
test prop11_extreme_integer_bounds_no_overflow(
  params via fuzz.tuple3(
    fuzz.int_between(1_000_000_000_000, max_ada_supply_lovelace),
    fuzz.int_between(1, 1_000_000_000_000),
    fuzz.int_between(1, 1_000_000_000_000),
  ),
) {
  let (huge_cap, maob, raw_debit) = params
  let debit = raw_debit % maob + 1
  // Also test > 2^63 (9_223_372_036_854_775_807) arithmetic invariance
  let ultra_cap = huge_cap + 10_000_000_000_000_000_000
  let prev =
    VaultDatum {
      state_version,
      epoch: 1,
      initial_budget: maob,
      remaining_budget: maob,
    }
  let next = VaultDatum { ..prev, remaining_budget: maob - debit }
  let ok_spend =
    validate_spend_accounting(
      ultra_cap,
      ultra_cap - debit,
      prev,
      next,
      debit,
    )
  let ok_reject_plus1 =
    !validate_spend_accounting(
      ultra_cap,
      ultra_cap - (maob + 1),
      prev,
      VaultDatum { ..prev, remaining_budget: 0 },
      maob + 1,
    )
  let ok_deposit =
    validate_deposit_accounting(ultra_cap, ultra_cap + maob, prev, prev)
  ok_spend && ok_reject_plus1 && ok_deposit
}

/// PROP12 — Interleaved multi-epoch lifecycle (Spend, Deposit, RenewBudget):
/// INV01, INV03, INV04, INV05 hold at every step across arbitrary transitions.
test prop12_interleaved_multi_epoch_lifecycle(
  actions via fuzz.list_between(
    fuzz.tuple(fuzz.int_between(0, 2), fuzz.int_between(1_000_000, 80_000_000)),
    2,
    12,
  ),
) {
  let init_cap = 1_000_000_000
  let init_maob = 100_000_000
  let init_datum =
    VaultDatum {
      state_version,
      epoch: 1,
      initial_budget: init_maob,
      remaining_budget: init_maob,
    }
  let (_, _, _, all_ok) =
    list.foldl(
      actions,
      (init_cap, init_datum, 0, True),
      fn(act, acc) {
        let (cap, datum, epoch_spent, ok) = acc
        let (kind, amt) = act
        if kind == 0 {
          // Spend attempt
          if amt <= datum.remaining_budget && cap > amt + 2_000_000 {
            let next_d =
              VaultDatum { ..datum, remaining_budget: datum.remaining_budget - amt }
            let step_ok =
              validate_spend_accounting(cap, cap - amt, datum, next_d, amt) && is_valid_datum(
                next_d,
              ) && epoch_spent + amt <= datum.initial_budget
            (cap - amt, next_d, epoch_spent + amt, ok && step_ok)
          } else {
            (cap, datum, epoch_spent, ok)
          }
        } else if kind == 1 {
          // Deposit: capital increases, MAOB & epoch strictly unchanged
          let step_ok =
            validate_deposit_accounting(cap, cap + amt, datum, datum) && is_valid_datum(
              datum,
            )
          (cap + amt, datum, epoch_spent, ok && step_ok)
        } else {
          // RenewBudget: epoch + 1, fresh epoch_spent = 0, capital preserved
          let next_d =
            VaultDatum {
              state_version,
              epoch: datum.epoch + 1,
              initial_budget: amt,
              remaining_budget: amt,
            }
          let step_ok =
            validate_renewal_accounting(cap, cap, datum, next_d, amt) && is_valid_datum(
              next_d,
            )
          (cap, next_d, 0, ok && step_ok)
        }
      },
    )
  all_ok
}
