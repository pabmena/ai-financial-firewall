use aiken/collection/list
use cardano/address.{Address}
use cardano/assets
use cardano/transaction.{Input, Output, OutputReference}
use financial_firewall/state.{is_ada_only, is_valid_datum}
use financial_firewall/types.{VaultDatum}

/// INV01 on Initialize: epoch starts at 1 and remaining budget equals initial MAOB.
pub fn validate_init_datum(datum: VaultDatum) -> Bool {
  is_valid_datum(datum) && datum.epoch == 1 && datum.remaining_budget == datum.initial_budget
}

/// INV02 / INV03 / INV07 on Spend: compute actual net vault debit directly from
/// transaction UTxOs, reject inconsistent redeemer declarations, and deduct
/// exact debit from remaining_budget.
pub fn validate_spend_accounting(
  vault_in_lovelace: Int,
  vault_out_lovelace: Int,
  prev: VaultDatum,
  next: VaultDatum,
  declared_debit: Int,
) -> Bool {
  let actual_debit = vault_in_lovelace - vault_out_lovelace
  actual_debit > 0 && actual_debit <= prev.remaining_budget && declared_debit == actual_debit && next.state_version == prev.state_version && next.epoch == prev.epoch && next.initial_budget == prev.initial_budget && next.remaining_budget == prev.remaining_budget - actual_debit
}

/// INV04 on Deposit: capital strictly increases while datum (budget & epoch)
/// remains completely unchanged.
pub fn validate_deposit_accounting(
  vault_in_lovelace: Int,
  vault_out_lovelace: Int,
  prev: VaultDatum,
  next: VaultDatum,
) -> Bool {
  vault_out_lovelace > vault_in_lovelace && next == prev
}

/// INV05 on RenewBudget: positive new MAOB, no implicit withdrawal, epoch + 1.
pub fn validate_renewal_accounting(
  vault_in_lovelace: Int,
  vault_out_lovelace: Int,
  prev: VaultDatum,
  next: VaultDatum,
  new_budget: Int,
) -> Bool {
  new_budget > 0 && vault_out_lovelace >= vault_in_lovelace && next.state_version == prev.state_version && next.epoch == prev.epoch + 1 && next.initial_budget == new_budget && next.remaining_budget == new_budget
}

/// INV09 on terminal Recover: zero vault lovelace may be diverted to any
/// address other than `recovery_destination`.
///
/// By ledger conservation:
///   vault_in + external_in == recovered_out + non_dest_out + fee
/// Enforcing `non_dest_out <= external_in` and `recovered_out > 0` guarantees:
///   - When fees are externally funded, 100% of vault_in reaches recovery_destination.
///   - In emergencies with no external inputs, vault_in - fee reaches recovery_destination
///     with zero possibility of diversion and zero permanent lock risk.
pub fn validate_recovery_conservation(
  own_ref: OutputReference,
  inputs: List<Input>,
  outputs: List<Output>,
  recovery_destination: Address,
) -> Bool {
  let external_in =
    list.foldl(
      inputs,
      0,
      fn(input, acc) {
        if input.output_reference == own_ref {
          acc
        } else {
          acc + assets.lovelace_of(input.output.value)
        }
      },
    )

  let (recovered_out, non_dest_out, dest_outputs_clean) =
    list.foldl(
      outputs,
      (0, 0, True),
      fn(output, acc) {
        let (rec_acc, non_acc, clean_acc) = acc
        let lovelace = assets.lovelace_of(output.value)
        if output.address == recovery_destination {
          let is_clean =
            output.reference_script == None && is_ada_only(output.value)
          (rec_acc + lovelace, non_acc, clean_acc && is_clean)
        } else {
          (rec_acc, non_acc + lovelace, clean_acc)
        }
      },
    )

  dest_outputs_clean && recovered_out > 0 && non_dest_out <= external_in
}
