import type { IFetcher, NetworkInput, UTxO } from "@meshsdk/core";

import { findSettingsUtxo, type Blueprint, type GiftCardProvider, type SettingsRef } from "../contract.js";
import { decodeSettings, type SettingsState } from "../settings.js";
import { FinancialFirewallContract, utxoLovelace } from "./contract.js";
import { decodeVaultDatum, type FirewallConfig, type FirewallScripts, type VaultDatum } from "./types.js";

export type LiveVaultSnapshot = {
  active: boolean;
  scripts: FirewallScripts;
  utxo: UTxO | null;
  utxoRef: string | null;
  capitalLovelace: bigint;
  datum: VaultDatum | null;
  settings: SettingsState | null;
  settingsUtxoRef: string | null;
};

/**
 * Browser-safe read-only vault service (requires NO private wallet or mnemonic).
 * Designed for direct reuse by the RUN007 frontend and public verification tools.
 */
export class FirewallVaultService {
  private readonly provider: IFetcher;
  private readonly contract: FinancialFirewallContract;

  constructor(input: {
    provider: IFetcher;
    network: NetworkInput;
    blueprint?: Blueprint;
  }) {
    this.provider = input.provider;
    this.contract = new FinancialFirewallContract({
      provider: input.provider as GiftCardProvider,
      network: input.network,
      blueprint: input.blueprint,
    });
  }

  async readSettings(settingsRef: SettingsRef): Promise<{
    utxo: UTxO;
    state: SettingsState;
  } | null> {
    const utxo = await findSettingsUtxo(this.provider, settingsRef);
    if (!utxo?.output.plutusData) return null;
    const { state } = decodeSettings(utxo.output.plutusData);
    return { utxo, state };
  }

  async readVaultSnapshot(
    config: FirewallConfig,
    settingsRef?: SettingsRef,
  ): Promise<LiveVaultSnapshot> {
    const scripts = this.contract.getScripts(config);
    const utxos = await this.provider.fetchAddressUTxOs(
      scripts.vaultAddress,
      scripts.stateAssetUnit,
    );
    const liveUtxo = utxos.find((u) => u.output.plutusData !== undefined) ?? null;

    const settingsInfo = settingsRef ? await this.readSettings(settingsRef) : null;

    if (!liveUtxo || !liveUtxo.output.plutusData) {
      return {
        active: false,
        scripts,
        utxo: null,
        utxoRef: null,
        capitalLovelace: 0n,
        datum: null,
        settings: settingsInfo?.state ?? null,
        settingsUtxoRef: settingsInfo
          ? `${settingsInfo.utxo.input.txHash}#${settingsInfo.utxo.input.outputIndex}`
          : null,
      };
    }

    return {
      active: true,
      scripts,
      utxo: liveUtxo,
      utxoRef: `${liveUtxo.input.txHash}#${liveUtxo.input.outputIndex}`,
      capitalLovelace: utxoLovelace(liveUtxo),
      datum: decodeVaultDatum(liveUtxo.output.plutusData),
      settings: settingsInfo?.state ?? null,
      settingsUtxoRef: settingsInfo
        ? `${settingsInfo.utxo.input.txHash}#${settingsInfo.utxo.input.outputIndex}`
        : null,
    };
  }
}
