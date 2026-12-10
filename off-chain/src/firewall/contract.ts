import {
  applyParamsToScript,
  mint,
  output,
  referenceInput,
  resolveScriptHash,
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

import {
  bundledBlueprint,
  findValidator,
  LANGUAGE_VERSION,
  type Blueprint,
  type GiftCardProvider,
} from "../contract.js";
import {
  decodeVaultDatum,
  encodeBurnVaultRedeemer,
  encodeDepositRedeemer,
  encodeFirewallConfigJson,
  encodeInitVaultRedeemer,
  encodeRecoverRedeemer,
  encodeRenewBudgetRedeemer,
  encodeSpendRedeemer,
  encodeVaultDatum,
  FIREWALL_STATE_VERSION,
  type FirewallConfig,
  type FirewallScripts,
  type VaultDatum,
} from "./types.js";

export function getFirewallCompiledCode(blueprint?: Blueprint | null): string {
  const bp = blueprint ?? bundledBlueprint;
  if (!bp) {
    throw new Error(
      "No blueprint bundled. Run `just build-on-chain` and `just build-off-chain` first.",
    );
  }
  return findValidator(bp, "financial_firewall.mint");
}

export function utxoLovelace(utxo: UTxO): bigint {
  const lovelace = utxo.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? "0";
  return BigInt(lovelace);
}

export type FirewallContractInput = {
  provider: GiftCardProvider;
  network: NetworkInput;
  blueprint?: Blueprint;
};

/**
 * Browser-safe production transaction builders for AI Financial Firewall (C11 V4).
 *
 * Adversarial override hooks are strictly isolated in `./testing.ts` and are
 * NOT exposed by this class. On-chain Plutus V3 validators remain the sole
 * authoritative financial boundary.
 */
export class FinancialFirewallContract {
  private readonly provider: GiftCardProvider;
  private readonly builder: TxBuilder;
  private readonly compiledCode: string;

  constructor(input: FirewallContractInput) {
    this.provider = input.provider;
    this.builder = new TxBuilder({ network: input.network, provider: input.provider });
    this.compiledCode = getFirewallCompiledCode(input.blueprint);
  }

  getScripts(config: FirewallConfig): FirewallScripts {
    const paramJson = encodeFirewallConfigJson(config);
    const scriptCbor = applyParamsToScript(this.compiledCode, [paramJson], "JSON");
    const policyId = resolveScriptHash(scriptCbor, LANGUAGE_VERSION);
    const vaultAddress = this.builder.scriptAddress({
      code: scriptCbor,
      version: LANGUAGE_VERSION,
    });
    return {
      scriptCbor,
      policyId,
      scriptHash: policyId,
      vaultAddress,
      stateAssetUnit: policyId + config.stateTokenNameHex,
    };
  }

  async findVaultUtxo(config: FirewallConfig): Promise<{
    utxo: UTxO;
    datum: VaultDatum;
    lovelace: bigint;
  }> {
    const scripts = this.getScripts(config);
    const utxos = await this.provider.fetchAddressUTxOs(
      scripts.vaultAddress,
      scripts.stateAssetUnit,
    );
    const utxo = utxos.find((u) => u.output.plutusData !== undefined);
    if (!utxo || !utxo.output.plutusData) {
      throw new Error(`Authenticated vault UTxO not found at ${scripts.vaultAddress}`);
    }
    return {
      utxo,
      datum: decodeVaultDatum(utxo.output.plutusData),
      lovelace: utxoLovelace(utxo),
    };
  }

  async buildInitialize(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    seedUtxo: UTxO;
    capitalLovelace: bigint;
    initialBudgetLovelace: bigint;
  }): Promise<{ built: BuiltTx; scripts: FirewallScripts; initDatum: VaultDatum }> {
    const scripts = this.getScripts(params.config);
    const initDatum: VaultDatum = {
      stateVersion: FIREWALL_STATE_VERSION,
      epoch: 1n,
      initialBudget: params.initialBudgetLovelace,
      remainingBudget: params.initialBudgetLovelace,
    };

    const parts: PartEntry[] = [
      spend.pubKey({ utxo: params.seedUtxo, label: "seedUtxo" }),
      mint.plutus({
        script: { code: scripts.scriptCbor, version: LANGUAGE_VERSION },
        redeemer: { data: encodeInitVaultRedeemer() },
        assets: { [params.config.stateTokenNameHex]: 1n },
      }),
      output({
        address: scripts.vaultAddress,
        value: {
          lovelace: params.capitalLovelace,
          [scripts.stateAssetUnit]: 1n,
        },
        datum: { type: "inline", data: encodeVaultDatum(initDatum) },
        label: "vaultInit",
      }),
      ...authorizationParts(params.config.renewalAuthority, undefined),
    ];

    const built = await this.builder.build(parts, { payer: params.payerWallet });
    return { built, scripts, initDatum };
  }

  async buildSpend(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    vaultUtxo: UTxO;
    debitLovelace: bigint;
    recipientAddress: string;
    settingsUtxo: UTxO;
  }): Promise<{ built: BuiltTx; nextDatum: VaultDatum; nextCapitalLovelace: bigint }> {
    const scripts = this.getScripts(params.config);
    const prevDatum = decodeVaultDatum(params.vaultUtxo.output.plutusData!);
    const prevCapital = utxoLovelace(params.vaultUtxo);
    const nextCapitalLovelace = prevCapital - params.debitLovelace;
    const nextDatum: VaultDatum = {
      stateVersion: prevDatum.stateVersion,
      epoch: prevDatum.epoch,
      initialBudget: prevDatum.initialBudget,
      remainingBudget: prevDatum.remainingBudget - params.debitLovelace,
    };

    const parts: PartEntry[] = [
      spend.plutus({
        utxo: params.vaultUtxo,
        script: { code: scripts.scriptCbor, version: LANGUAGE_VERSION },
        redeemer: { data: encodeSpendRedeemer(params.debitLovelace) },
        label: "vaultSpend",
      }),
      output({
        address: scripts.vaultAddress,
        value: {
          lovelace: nextCapitalLovelace,
          [scripts.stateAssetUnit]: 1n,
        },
        datum: { type: "inline", data: encodeVaultDatum(nextDatum) },
        label: "vaultContinuation",
      }),
      output({
        address: params.recipientAddress,
        value: { lovelace: params.debitLovelace },
        label: "spendRecipient",
      }),
      referenceInput({ utxo: params.settingsUtxo, label: "settings" }),
      ...authorizationParts(params.config.operator, undefined),
    ];

    const built = await this.builder.build(parts, { payer: params.payerWallet });
    return { built, nextDatum, nextCapitalLovelace };
  }

  async buildDeposit(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    vaultUtxo: UTxO;
    depositLovelace: bigint;
    signerCredential?: LibraryCredential;
  }): Promise<{ built: BuiltTx; nextDatum: VaultDatum; nextCapitalLovelace: bigint }> {
    const scripts = this.getScripts(params.config);
    const prevDatum = decodeVaultDatum(params.vaultUtxo.output.plutusData!);
    const prevCapital = utxoLovelace(params.vaultUtxo);
    const nextCapitalLovelace = prevCapital + params.depositLovelace;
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
          lovelace: nextCapitalLovelace,
          [scripts.stateAssetUnit]: 1n,
        },
        datum: { type: "inline", data: encodeVaultDatum(prevDatum) },
        label: "vaultContinuation",
      }),
      ...authorizationParts(authCred, undefined),
    ];

    const built = await this.builder.build(parts, { payer: params.payerWallet });
    return { built, nextDatum: prevDatum, nextCapitalLovelace };
  }

  async buildRenewBudget(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    vaultUtxo: UTxO;
    newBudgetLovelace: bigint;
  }): Promise<{ built: BuiltTx; nextDatum: VaultDatum; nextCapitalLovelace: bigint }> {
    const scripts = this.getScripts(params.config);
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
          lovelace: prevCapital,
          [scripts.stateAssetUnit]: 1n,
        },
        datum: { type: "inline", data: encodeVaultDatum(nextDatum) },
        label: "vaultContinuation",
      }),
      ...authorizationParts(params.config.renewalAuthority, undefined),
    ];

    const built = await this.builder.build(parts, { payer: params.payerWallet });
    return { built, nextDatum, nextCapitalLovelace: prevCapital };
  }

  /**
   * Legitimate terminal recovery builder targeting 100% capital delivery to
   * `config.recoveryDestination` with fees funded externally by `payerWallet`.
   */
  async buildRecover(params: {
    config: FirewallConfig;
    payerWallet: TxWallet;
    vaultUtxo: UTxO;
  }): Promise<{ built: BuiltTx; recoveredLovelace: bigint }> {
    const scripts = this.getScripts(params.config);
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
        address: params.config.recoveryDestination,
        value: { lovelace: recoveredLovelace },
        label: "recoveryDestination",
      }),
      ...authorizationParts(params.config.recoveryAuthority, undefined),
    ];

    const built = await this.builder.build(parts, { payer: params.payerWallet });
    return { built, recoveredLovelace };
  }
}
