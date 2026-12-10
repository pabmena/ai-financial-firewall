import type { IFetcher, NetworkInput } from "@meshsdk/core";

import type { Blueprint, GiftCardProvider } from "../contract.js";
import { FinancialFirewallContract, utxoLovelace } from "./contract.js";
import { decodeVaultDatum, type FirewallConfig, type VaultDatum } from "./types.js";
import { settingsRefFor, type SettingsDeployment } from "../settings.js";

export type SettingsManifest = {
  schemaVersion: "1.0.0";
  network: "preprod";
  networkMagic: 1;
  deployedAtUtc: string;
  policyId: string;
  tokenNameHex: string;
  scriptAddress: string;
  seedUtxo: { txHash: string; outputIndex: number };
  authKeyHash: string;
  applyDelayMs: number;
  launchTxHash: string;
  status: "ACTIVE";
  representativeTxs: Record<string, string>;
};

export type VaultDeploymentManifest = {
  schemaVersion: "1.0.0";
  instanceRole: "certification_vault" | "demo_vault";
  network: "preprod";
  networkMagic: 1;
  deployedAtUtc: string;
  sourceCommit: string;
  blueprintSha256: string;
  unparameterizedScriptHash: string;
  policyId: string;
  scriptHash: string;
  vaultAddress: string;
  stateTokenNameHex: string;
  stateAssetUnit: string;
  seedUtxo: { txHash: string; outputIndex: number };
  roles: {
    operatorKeyHash: string;
    renewalAuthorityKeyHash: string;
    recoveryAuthorityKeyHash: string;
    recoveryDestinationAddress: string;
  };
  settings: {
    policyId: string;
    tokenNameHex: string;
    scriptAddress: string;
  };
  initialCapitalLovelace: string;
  initialBudgetLovelace: string;
  initializationTxHash: string;
  status: "ACTIVE" | "CLOSED";
  representativeTxs: Record<string, string>;
};

export type ManifestVerificationResult = {
  ok: boolean;
  checks: {
    networkGateOk: boolean;
    derivedPolicyMatches: boolean;
    derivedAddressMatches: boolean;
    derivedAssetUnitMatches: boolean;
    onChainStateMatchesStatus: boolean;
  };
  derived: {
    policyId: string;
    scriptHash: string;
    vaultAddress: string;
    stateAssetUnit: string;
  };
  liveState?: {
    utxoRef: string;
    lovelace: string;
    datum: VaultDatum;
  } | null;
  errors: string[];
};

export function manifestToFirewallConfig(
  manifest: VaultDeploymentManifest,
): FirewallConfig {
  return {
    seedUtxo: manifest.seedUtxo,
    stateTokenNameHex: manifest.stateTokenNameHex,
    operator: { kind: "key", hash: manifest.roles.operatorKeyHash },
    renewalAuthority: { kind: "key", hash: manifest.roles.renewalAuthorityKeyHash },
    recoveryAuthority: { kind: "key", hash: manifest.roles.recoveryAuthorityKeyHash },
    recoveryDestination: manifest.roles.recoveryDestinationAddress,
    settingsPolicyId: manifest.settings.policyId,
    settingsTokenNameHex: manifest.settings.tokenNameHex,
  };
}

/**
 * Re-derive Settings identifiers from public manifest fields and verify exact match.
 */
export function verifySettingsManifestDerivation(manifest: SettingsManifest): {
  ok: boolean;
  errors: string[];
} {
  const errors: string[] = [];
  if (manifest.network !== "preprod" || manifest.networkMagic !== 1) {
    errors.push("Settings manifest must target Preprod (networkMagic=1)");
  }
  const deployment: SettingsDeployment = {
    seedUtxo: manifest.seedUtxo,
    authKeyHash: manifest.authKeyHash,
    applyDelay: manifest.applyDelayMs,
  };
  const derived = settingsRefFor(deployment, 0);
  if (derived.policyId !== manifest.policyId) {
    errors.push(`Settings policyId mismatch: derived=${derived.policyId} manifest=${manifest.policyId}`);
  }
  if (derived.tokenName !== manifest.tokenNameHex) {
    errors.push(`Settings tokenName mismatch: derived=${derived.tokenName} manifest=${manifest.tokenNameHex}`);
  }
  if (derived.address !== manifest.scriptAddress) {
    errors.push(`Settings address mismatch: derived=${derived.address} manifest=${manifest.scriptAddress}`);
  }
  return { ok: errors.length === 0, errors };
}

/**
 * Browser-safe public deployment manifest verifier reusable by the frontend:
 * 1. Re-derives script hash, policy ID, vault address, and state NFT unit from public parameters.
 * 2. Detects any tampering between parameters and declared identifiers.
 * 3. Queries live on-chain UTxO/datum/NFT state when a read-only provider is supplied.
 */
export async function verifyDeploymentManifest(
  manifest: VaultDeploymentManifest,
  options?: {
    provider?: IFetcher;
    network?: NetworkInput;
    blueprint?: Blueprint;
  },
): Promise<ManifestVerificationResult> {
  const errors: string[] = [];
  const networkGateOk = manifest.network === "preprod" && manifest.networkMagic === 1;
  if (!networkGateOk) {
    errors.push(
      `Manifest verification failed: expected preprod/magic 1, got ${manifest.network}/${manifest.networkMagic}`,
    );
  }

  const config = manifestToFirewallConfig(manifest);
  const contract = new FinancialFirewallContract({
    provider: (options?.provider ?? ({} as never)) as GiftCardProvider,
    network: options?.network ?? "preprod",
    blueprint: options?.blueprint,
  });
  const derived = contract.getScripts(config);

  const derivedPolicyMatches =
    derived.policyId === manifest.policyId && derived.scriptHash === manifest.scriptHash;
  if (!derivedPolicyMatches) {
    errors.push(
      `Manifest verification failed: derived policyId=${derived.policyId} does not match manifest=${manifest.policyId}`,
    );
  }

  const derivedAddressMatches = derived.vaultAddress === manifest.vaultAddress;
  if (!derivedAddressMatches) {
    errors.push(
      `Manifest verification failed: derived vaultAddress=${derived.vaultAddress} does not match manifest=${manifest.vaultAddress}`,
    );
  }

  const derivedAssetUnitMatches = derived.stateAssetUnit === manifest.stateAssetUnit;
  if (!derivedAssetUnitMatches) {
    errors.push(
      `Manifest verification failed: derived stateAssetUnit=${derived.stateAssetUnit} does not match manifest=${manifest.stateAssetUnit}`,
    );
  }

  let onChainStateMatchesStatus = true;
  let liveState: ManifestVerificationResult["liveState"] = undefined;

  if (options?.provider) {
    const utxos = await options.provider.fetchAddressUTxOs(
      derived.vaultAddress,
      derived.stateAssetUnit,
    );
    const liveUtxo = utxos.find((u) => u.output.plutusData !== undefined);
    if (manifest.status === "ACTIVE") {
      if (!liveUtxo || !liveUtxo.output.plutusData) {
        onChainStateMatchesStatus = false;
        liveState = null;
        errors.push(
          "Manifest verification failed: ACTIVE vault has no live authenticated NFT UTxO on-chain.",
        );
      } else {
        const datum = decodeVaultDatum(liveUtxo.output.plutusData);
        liveState = {
          utxoRef: `${liveUtxo.input.txHash}#${liveUtxo.input.outputIndex}`,
          lovelace: utxoLovelace(liveUtxo).toString(),
          datum,
        };
      }
    } else {
      liveState = null;
      if (utxos.length > 0) {
        onChainStateMatchesStatus = false;
        errors.push(
          `Manifest verification failed: CLOSED vault still has ${utxos.length} UTxO(s) carrying state NFT on-chain.`,
        );
      }
    }
  }

  return {
    ok: errors.length === 0,
    checks: {
      networkGateOk,
      derivedPolicyMatches,
      derivedAddressMatches,
      derivedAssetUnitMatches,
      onChainStateMatchesStatus,
    },
    derived: {
      policyId: derived.policyId,
      scriptHash: derived.scriptHash,
      vaultAddress: derived.vaultAddress,
      stateAssetUnit: derived.stateAssetUnit,
    },
    liveState,
    errors,
  };
}
