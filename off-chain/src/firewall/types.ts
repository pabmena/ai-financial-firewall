import {
  builtinByteString,
  conStr,
  conStr0,
  conStr1,
  conStr2,
  deserializeAddress,
  deserializeDatum,
  integer,
  mConStr,
  mConStr0,
  mConStr1,
  mConStr2,
  outputReference,
  stringToHex,
  type Data,
} from "@meshsdk/core";
import type { Credential as LibraryCredential } from "@contracts-library/meshjs";

export const FIREWALL_STATE_VERSION = 1n;
export const DEFAULT_STATE_TOKEN_NAME = "AFF_VAULT";
export const DEFAULT_STATE_TOKEN_NAME_HEX = stringToHex(DEFAULT_STATE_TOKEN_NAME);

export type SeedUtxoRef = {
  txHash: string;
  outputIndex: number;
};

export type FirewallConfig = {
  seedUtxo: SeedUtxoRef;
  /** Hex-encoded asset name of the unique vault state NFT. */
  stateTokenNameHex: string;
  operator: LibraryCredential;
  renewalAuthority: LibraryCredential;
  recoveryAuthority: LibraryCredential;
  /** Fixed Bech32 address where emergency recovery delivers vault funds. */
  recoveryDestination: string;
  /** Authenticated ContractsLibrary Settings policy ID. */
  settingsPolicyId: string;
  /** Hex-encoded ContractsLibrary Settings NFT token name. */
  settingsTokenNameHex: string;
};

export type VaultDatum = {
  stateVersion: bigint;
  epoch: bigint;
  initialBudget: bigint;
  remainingBudget: bigint;
};

export type FirewallScripts = {
  scriptCbor: string;
  policyId: string;
  scriptHash: string;
  vaultAddress: string;
  stateAssetUnit: string;
};

export function credentialToPlutusJson(cred: LibraryCredential) {
  if (cred.kind === "key") {
    return conStr0([builtinByteString(cred.hash)]);
  }
  return conStr1([builtinByteString(cred.hash)]);
}

export function addressToPlutusJson(bech32Address: string) {
  const parts = deserializeAddress(bech32Address);
  const paymentCred = parts.pubKeyHash
    ? conStr0([builtinByteString(parts.pubKeyHash)])
    : parts.scriptHash
      ? conStr1([builtinByteString(parts.scriptHash)])
      : (() => {
          throw new Error(`Invalid payment credential in address: ${bech32Address}`);
        })();

  const stakeCredOption = parts.stakeCredentialHash
    ? conStr0([conStr0([conStr0([builtinByteString(parts.stakeCredentialHash)])])])
    : parts.stakeScriptCredentialHash
      ? conStr0([conStr0([conStr1([builtinByteString(parts.stakeScriptCredentialHash)])])])
      : conStr1([]);

  return conStr0([paymentCred, stakeCredOption]);
}

export function encodeFirewallConfigJson(config: FirewallConfig) {
  return conStr0([
    outputReference(config.seedUtxo.txHash, config.seedUtxo.outputIndex),
    builtinByteString(config.stateTokenNameHex),
    credentialToPlutusJson(config.operator),
    credentialToPlutusJson(config.renewalAuthority),
    credentialToPlutusJson(config.recoveryAuthority),
    addressToPlutusJson(config.recoveryDestination),
    builtinByteString(config.settingsPolicyId),
    builtinByteString(config.settingsTokenNameHex),
  ]);
}

export function encodeVaultDatum(datum: VaultDatum): Data {
  return mConStr0([
    datum.stateVersion,
    datum.epoch,
    datum.initialBudget,
    datum.remainingBudget,
  ]);
}

type PlutusJsonDatum = {
  constructor?: number | bigint;
  fields?: Array<{ int?: number | bigint }>;
};

export function decodeVaultDatum(datumCbor: string): VaultDatum {
  const json = deserializeDatum<PlutusJsonDatum>(datumCbor);
  if (Number(json.constructor) !== 0 || !json.fields || json.fields.length !== 4) {
    throw new Error("Invalid VaultDatum CBOR structure");
  }
  const [ver, epoch, initB, remB] = json.fields;
  if (
    ver?.int === undefined ||
    epoch?.int === undefined ||
    initB?.int === undefined ||
    remB?.int === undefined
  ) {
    throw new Error("VaultDatum fields must be integers");
  }
  return {
    stateVersion: BigInt(ver.int),
    epoch: BigInt(epoch.int),
    initialBudget: BigInt(initB.int),
    remainingBudget: BigInt(remB.int),
  };
}

export function encodeInitVaultRedeemer(): Data {
  return mConStr0([]);
}

export function encodeBurnVaultRedeemer(): Data {
  return mConStr1([]);
}

export function encodeSpendRedeemer(declaredDebit: bigint): Data {
  return mConStr0([declaredDebit]);
}

export function encodeDepositRedeemer(): Data {
  return mConStr1([]);
}

export function encodeRenewBudgetRedeemer(newBudget: bigint): Data {
  return mConStr2([newBudget]);
}

export function encodeRecoverRedeemer(): Data {
  return mConStr(3, []);
}

export function encodeSpendRedeemerJson(declaredDebit: bigint): object {
  return conStr0([integer(Number(declaredDebit))]);
}

export function encodeRenewBudgetRedeemerJson(newBudget: bigint): object {
  return conStr2([integer(Number(newBudget))]);
}

export function encodeRecoverRedeemerJson(): object {
  return conStr(3, []);
}
