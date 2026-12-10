import {
  mint,
  output,
  referenceInput,
  spend,
  TxBuilder,
  type BuiltTx,
  type NetworkInput,
  type PartEntry,
  type TxWallet,
  type UTxO,
} from "@meshsdk/core";
import {
  authorizationParts,
  type Credential as LibraryCredential,
} from "@contracts-library/meshjs";

import { LANGUAGE_VERSION, type Blueprint, type GiftCardProvider } from "../contract.js";
import { FinancialFirewallContract, utxoLovelace } from "./contract.js";
import {
  decodeVaultDatum,
  encodeBurnVaultRedeemer,
  encodeDepositRedeemer,
  encodeInitVaultRedeemer,
  encodeRecoverRedeemer,
  encodeRenewBudgetRedeemer,
  encodeSpendRedeemer,
  encodeVaultDatum,
  FIREWALL_STATE_VERSION,
  type FirewallConfig,
  type VaultDatum,
} from "./types.js";

/**
 * @internal
 * Isolated adversarial transaction builder strictly for negative QA testing
 * and Phase-2 Plutus script evaluation. Intentionally excluded from the public
 * browser/frontend package root (`src/index.ts`).
 */
export class AdversarialFirewallBuilder {
  private readonly builder: TxBuilder;
  private readonly contract: FinancialFirewallContract;

  constructor(input: {
    provider: GiftCardProvider;
    network: NetworkInput;
    blueprint?: Blueprint;
  }) {
    this.builder = new TxBuilder({ network: input.network, provider: input.provider });
    this.contract = new FinancialFirewallContract(input);
  }

  async buildAdversarialInitialize(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    seedUtxo: UTxO;
    capitalLovelace: bigint;
    initialBudgetLovelace: bigint;
    overrideSigner?: LibraryCredential;
    overrideDatum?: VaultDatum;
  }): Promise<BuiltTx> {
    const scripts = this.contract.getScripts(params.config);
    const initDatum: VaultDatum = params.overrideDatum ?? {
      stateVersion: FIREWALL_STATE_VERSION,
      epoch: 1n,
      initialBudget: params.initialBudgetLovelace,
      remainingBudget: params.initialBudgetLovelace,
    };
    const authCred = params.overrideSigner ?? params.config.renewalAuthority;
    const parts: PartEntry[] = [
      spend.pubKey({ utxo: params.seedUtxo, label: "seedUtxo" }),
      mint.plutus({
        script: { code: scripts.scriptCbor, version: LANGUAGE_VERSION },
        redeemer: { data: encodeInitVaultRedeemer() },
        assets: { [params.config.stateTokenNameHex]: 1n },
      }),
      output({
        address: scripts.vaultAddress,
        value: { lovelace: params.capitalLovelace, [scripts.stateAssetUnit]: 1n },
        datum: { type: "inline", data: encodeVaultDatum(initDatum) },
        label: "vaultInit",
      }),
      ...authorizationParts(authCred, undefined),
    ];
    return this.builder.build(parts, { payer: params.payerWallet });
  }

  async buildAdversarialSpend(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    vaultUtxo: UTxO;
    debitLovelace: bigint;
    recipientAddress: string;
    settingsUtxo?: UTxO;
    overrideDeclaredDebit?: bigint;
    overrideNextDatum?: VaultDatum;
    overrideSigner?: LibraryCredential | null;
  }): Promise<BuiltTx> {
    const scripts = this.contract.getScripts(params.config);
    const prevDatum = decodeVaultDatum(params.vaultUtxo.output.plutusData!);
    const prevCapital = utxoLovelace(params.vaultUtxo);
    const nextCapitalLovelace = prevCapital - params.debitLovelace;
    const nextDatum: VaultDatum = params.overrideNextDatum ?? {
      stateVersion: prevDatum.stateVersion,
      epoch: prevDatum.epoch,
      initialBudget: prevDatum.initialBudget,
      remainingBudget: prevDatum.remainingBudget - params.debitLovelace,
    };
    const declaredDebit = params.overrideDeclaredDebit ?? params.debitLovelace;

    const parts: PartEntry[] = [
      spend.plutus({
        utxo: params.vaultUtxo,
        script: { code: scripts.scriptCbor, version: LANGUAGE_VERSION },
        redeemer: { data: encodeSpendRedeemer(declaredDebit) },
        label: "vaultSpend",
      }),
      output({
        address: scripts.vaultAddress,
        value: { lovelace: nextCapitalLovelace, [scripts.stateAssetUnit]: 1n },
        datum: { type: "inline", data: encodeVaultDatum(nextDatum) },
        label: "vaultContinuation",
      }),
      output({
        address: params.recipientAddress,
        value: { lovelace: params.debitLovelace },
        label: "spendRecipient",
      }),
    ];
    if (params.settingsUtxo) {
      parts.push(referenceInput({ utxo: params.settingsUtxo, label: "settings" }));
    }
    if (params.overrideSigner !== null) {
      const authCred = params.overrideSigner ?? params.config.operator;
      parts.push(...authorizationParts(authCred, undefined));
    }
    return this.builder.build(parts, { payer: params.payerWallet });
  }

  async buildAdversarialDeposit(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    vaultUtxo: UTxO;
    depositLovelace: bigint;
    signerCredential?: LibraryCredential;
    overrideNextDatum: VaultDatum;
  }): Promise<BuiltTx> {
    const scripts = this.contract.getScripts(params.config);
    const prevCapital = utxoLovelace(params.vaultUtxo);
    const authCred = params.signerCredential ?? params.config.operator;
    const parts: PartEntry[] = [
      spend.plutus({
        utxo: params.vaultUtxo,
        script: { code: scripts.scriptCbor, version: LANGUAGE_VERSION },
        redeemer: { data: encodeDepositRedeemer() },
        label: "vaultDeposit",
      }),
      output({
        address: scripts.vaultAddress,
        value: {
          lovelace: prevCapital + params.depositLovelace,
          [scripts.stateAssetUnit]: 1n,
        },
        datum: { type: "inline", data: encodeVaultDatum(params.overrideNextDatum) },
        label: "vaultContinuation",
      }),
      ...authorizationParts(authCred, undefined),
    ];
    return this.builder.build(parts, { payer: params.payerWallet });
  }

  async buildAdversarialRenewBudget(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    vaultUtxo: UTxO;
    newBudgetLovelace: bigint;
    overrideSigner?: LibraryCredential | null;
    overrideVaultOutLovelace?: bigint;
  }): Promise<BuiltTx> {
    const scripts = this.contract.getScripts(params.config);
    const prevDatum = decodeVaultDatum(params.vaultUtxo.output.plutusData!);
    const prevCapital = utxoLovelace(params.vaultUtxo);
    const nextDatum: VaultDatum = {
      stateVersion: prevDatum.stateVersion,
      epoch: prevDatum.epoch + 1n,
      initialBudget: params.newBudgetLovelace,
      remainingBudget: params.newBudgetLovelace,
    };
    const parts: PartEntry[] = [
      spend.plutus({
        utxo: params.vaultUtxo,
        script: { code: scripts.scriptCbor, version: LANGUAGE_VERSION },
        redeemer: { data: encodeRenewBudgetRedeemer(params.newBudgetLovelace) },
        label: "vaultRenew",
      }),
      output({
        address: scripts.vaultAddress,
        value: {
          lovelace: params.overrideVaultOutLovelace ?? prevCapital,
          [scripts.stateAssetUnit]: 1n,
        },
        datum: { type: "inline", data: encodeVaultDatum(nextDatum) },
        label: "vaultContinuation",
      }),
    ];
    if (params.overrideSigner !== null) {
      const authCred = params.overrideSigner ?? params.config.renewalAuthority;
      parts.push(...authorizationParts(authCred, undefined));
    }
    return this.builder.build(parts, { payer: params.payerWallet });
  }

  async buildAdversarialRecover(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    vaultUtxo: UTxO;
    overrideSigner?: LibraryCredential | null;
    overrideDestination?: string;
  }): Promise<BuiltTx> {
    const scripts = this.contract.getScripts(params.config);
    const recoveredLovelace = utxoLovelace(params.vaultUtxo);
    const parts: PartEntry[] = [
      spend.plutus({
        utxo: params.vaultUtxo,
        script: { code: scripts.scriptCbor, version: LANGUAGE_VERSION },
        redeemer: { data: encodeRecoverRedeemer() },
        label: "vaultRecover",
      }),
      mint.plutus({
        script: { code: scripts.scriptCbor, version: LANGUAGE_VERSION },
        redeemer: { data: encodeBurnVaultRedeemer() },
        assets: { [params.config.stateTokenNameHex]: -1n },
      }),
      output({
        address: params.overrideDestination ?? params.config.recoveryDestination,
        value: { lovelace: recoveredLovelace },
        label: "recoveryDestination",
      }),
    ];
    if (params.overrideSigner !== null) {
      const authCred = params.overrideSigner ?? params.config.recoveryAuthority;
      parts.push(...authorizationParts(authCred, undefined));
    }
    return this.builder.build(parts, { payer: params.payerWallet });
  }
}
