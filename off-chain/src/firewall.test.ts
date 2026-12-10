import { describe, expect, it } from "vitest";
import { MeshWallet, deserializeAddress, serializeData } from "@meshsdk/core";

import { hasBundledBlueprint } from "./contract.js";
import {
  DEFAULT_STATE_TOKEN_NAME_HEX,
  FinancialFirewallContract,
  FIREWALL_STATE_VERSION,
  decodeVaultDatum,
  encodeFirewallConfigJson,
  encodeVaultDatum,
  getFirewallCompiledCode,
  type FirewallConfig,
  type VaultDatum,
} from "./firewall/index.js";

async function randomTestKeyHash(): Promise<{ address: string; keyHash: string }> {
  const brewed = MeshWallet.brew();
  const words = Array.isArray(brewed) ? brewed : String(brewed).split(" ");
  const wallet = new MeshWallet({
    networkId: 0,
    key: { type: "mnemonic", words },
  });
  await wallet.init();
  const address = await wallet.getChangeAddress();
  const { pubKeyHash } = deserializeAddress(address);
  return { address, keyHash: pubKeyHash };
}

describe("FinancialFirewall off-chain bindings", () => {
  it("bundles the compiled financial_firewall multivalidator in plutus.json", () => {
    expect(hasBundledBlueprint()).toBe(true);
    const code = getFirewallCompiledCode();
    expect(code.length).toBeGreaterThan(100);
  });

  it("round-trips VaultDatum Plutus Data using exact integer lovelace", () => {
    const datum: VaultDatum = {
      stateVersion: FIREWALL_STATE_VERSION,
      epoch: 2n,
      initialBudget: 100_000_000n,
      remainingBudget: 25_000_000n,
    };
    const encodedCbor = serializeData(encodeVaultDatum(datum));
    const decoded = decodeVaultDatum(encodedCbor);
    expect(decoded).toEqual(datum);
  });

  it("derives identical policyId and scriptHash with independent credentials", async () => {
    const op = await randomTestKeyHash();
    const ren = await randomTestKeyHash();
    const rec = await randomTestKeyHash();
    const dest = await randomTestKeyHash();

    // Ensure independent seeds yield distinct payment key hashes
    expect(new Set([op.keyHash, ren.keyHash, rec.keyHash, dest.keyHash]).size).toBe(4);

    const config: FirewallConfig = {
      seedUtxo: { txHash: "a".repeat(64), outputIndex: 0 },
      stateTokenNameHex: DEFAULT_STATE_TOKEN_NAME_HEX,
      operator: { kind: "key", hash: op.keyHash },
      renewalAuthority: { kind: "key", hash: ren.keyHash },
      recoveryAuthority: { kind: "key", hash: rec.keyHash },
      recoveryDestination: dest.address,
      settingsPolicyId: "1".repeat(56),
      settingsTokenNameHex: "73657474696e6773",
    };

    const json = encodeFirewallConfigJson(config);
    expect(json).toBeDefined();

    const dummyProvider = {} as never;
    const contract = new FinancialFirewallContract({
      provider: dummyProvider,
      network: "preprod",
    });
    const scripts = contract.getScripts(config);
    expect(scripts.policyId).toMatch(/^[0-9a-f]{56}$/);
    expect(scripts.scriptHash).toBe(scripts.policyId);
    expect(scripts.vaultAddress.startsWith("addr_test1")).toBe(true);
    expect(scripts.stateAssetUnit).toBe(scripts.policyId + DEFAULT_STATE_TOKEN_NAME_HEX);

    // Verify enterprise script address (no stake credential)
    const parsed = deserializeAddress(scripts.vaultAddress);
    expect(parsed.scriptHash).toBe(scripts.policyId);
    expect(parsed.stakeCredentialHash).toBe("");
    expect(parsed.stakeScriptCredentialHash).toBe("");
  });
});
