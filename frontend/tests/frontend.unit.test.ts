import { describe, expect, it } from "vitest";

import {
  decodeCip30UtxoInputRef,
  discoverCip30Wallets,
  parseCardanoAddress,
  resolveAuthorityRole,
  verifyWalletUnchangedBeforeSign,
  type Cip30Api,
} from "../src/adapters/cip30";
import {
  formatLovelaceToAda,
  parseAdaToLovelace,
  preprodExplorerAddressUrl,
  preprodExplorerPolicyUrl,
  preprodExplorerTxUrl,
  safeJsonStringify,
} from "../src/domain/serialization";
import { simulateFinancialExposure } from "../src/domain/simulator";
import type { VaultRolesPublic } from "../src/domain/types";
import { TransactionLifecycleGuard } from "../src/services/lifecycle";
import { parseImportedManifestJson } from "../src/services/vault-store";

const ROLES: VaultRolesPublic = {
  operatorKeyHash: "125ef93c996a2201f6855b74ad2ca839412de3ad309e9c4adf858b90",
  renewalAuthorityKeyHash: "c573e4aa3dd842637e9517b3c4edd8c3069ce0570b349dfad70016b1",
  recoveryAuthorityKeyHash: "3c82c72b038f0f3b3f9e356199f4c3e61232de98a3b99f77be1da19d",
  recoveryDestinationAddress:
    "addr_test1qzem43r7z445hjdxcvc06yrclusulqywf7ltqqy3qlhvuzfwnf9hh60ajm9dxsxdym5mwx434zjwjvv6ypq3q7cmt5ysstuknl",
};
const SETTINGS_AUTH = "5cfe9493c1cc49011db3eefafe8e6d57e407475dec080a852d7fdc40";

describe("FE014–FE018: Financial Exposure Simulator (Pure BigInt Math)", () => {
  it("FE014: computes default 1,000 / 100 tADA scenario accurately", () => {
    const res = simulateFinancialExposure("1000", "100");
    expect(res.valid).toBe(true);
    expect(res.ordinaryExposureLovelace).toBe(100_000_000n);
    expect(res.capitalOutsideBudgetLovelace).toBe(900_000_000n);
    expect(res.percentageOutsideBudget).toBe("90.00");
    expect(res.percentageOrdinaryExposure).toBe("10.00");
  });

  it("FE015–FE018: handles 0 MAOB, equal, > capital, 0 capital, invalid, and lovelace precision", () => {
    expect(simulateFinancialExposure("1000", "0").percentageOutsideBudget).toBe("100.00");
    expect(simulateFinancialExposure("1000", "1000").percentageOutsideBudget).toBe("0.00");
    const over = simulateFinancialExposure("500", "1200");
    expect(over.ordinaryExposureLovelace).toBe(500_000_000n);
    expect(over.warning).toContain("exceeds Treasury Capital");
    expect(simulateFinancialExposure("0", "100").warning).toContain("0 tADA");
    expect(simulateFinancialExposure("-100", "50").valid).toBe(false);
    expect(simulateFinancialExposure("1000.000001", "0.000001").capitalOutsideBudgetLovelace).toBe(
      1_000_000_000n,
    );
  });
});

describe("QA007-05 / FC021–FC023: CIP-30 CBOR UTxO Decoding, Discovery & Pre-Sign Network Check", () => {
  it("decodes real CIP-30 TransactionUnspentOutput CBOR input refs accurately", () => {
    const fakeTxHash = "ab".repeat(32);
    // CBOR: 82 (array 2) 82 (input array 2) 58 20 <32-byte txHash> 02 (index=2) 82 41 00 00 (dummy output)
    const cborHex = `82825820${fakeTxHash}0282410000`;
    const decoded = decodeCip30UtxoInputRef(cborHex);
    expect(decoded).toEqual({
      txHash: fakeTxHash,
      outputIndex: 2,
      ref: `${fakeTxHash}#2`,
    });

    // Large output index (>23 using 0x18 uint8)
    const cborIdx30 = `82825820${fakeTxHash}181e82410000`;
    expect(decodeCip30UtxoInputRef(cborIdx30)?.outputIndex).toBe(30);
    expect(decodeCip30UtxoInputRef("deadbeef")).toBeNull();
  });

  it("FC023: blocks signing if wallet switches network (to Mainnet) or account after preflight", async () => {
    const opAddr =
      "addr_test1qqf9a7fun94zyq0ks4dhftfv4qu5zt0r45cfa8z2m7zchyxarwvkeegacecss56lhcyjrpm7r8ndd7swhw9s4qr9z45s3sdxd9";
    const otherAddr =
      "addr_test1qrzh8e928hvyycm7j5tm838dmrpsd88q2u9nf8066uqpdvdaman5hm9q95wrpg49dpkkpkl2rd5dwjlxq0v5wjkslpwslze9ux";

    const mainnetApi = {
      getNetworkId: async () => 1,
      getChangeAddress: async () => opAddr,
    } as unknown as Cip30Api;
    const netCheck = await verifyWalletUnchangedBeforeSign({
      api: mainnetApi,
      expectedNetworkId: 0,
      expectedAddress: opAddr,
    });
    expect(netCheck.ok).toBe(false);
    if (!netCheck.ok) expect(netCheck.reason).toContain("MAINNET BLOCKED");

    const switchedAcctApi = {
      getNetworkId: async () => 0,
      getChangeAddress: async () => otherAddr,
    } as unknown as Cip30Api;
    const acctCheck = await verifyWalletUnchangedBeforeSign({
      api: switchedAcctApi,
      expectedNetworkId: 0,
      expectedAddress: opAddr,
    });
    expect(acctCheck.ok).toBe(false);
    if (!acctCheck.ok) expect(acctCheck.reason).toContain("account changed");
  });

  it("resolves all 4 independent authorities and prioritizes Lace first", () => {
    const opAddr =
      "addr_test1qqf9a7fun94zyq0ks4dhftfv4qu5zt0r45cfa8z2m7zchyxarwvkeegacecss56lhcyjrpm7r8ndd7swhw9s4qr9z45s3sdxd9";
    const parsed = parseCardanoAddress(opAddr);
    expect(parsed.paymentKeyHash).toBe(ROLES.operatorKeyHash);
    expect(resolveAuthorityRole(ROLES.operatorKeyHash, ROLES, SETTINGS_AUTH)).toBe("OPERATOR");
    expect(resolveAuthorityRole(ROLES.renewalAuthorityKeyHash, ROLES, SETTINGS_AUTH)).toBe(
      "RENEWAL_AUTHORITY",
    );
    expect(resolveAuthorityRole(ROLES.recoveryAuthorityKeyHash, ROLES, SETTINGS_AUTH)).toBe(
      "RECOVERY_AUTHORITY",
    );
    expect(resolveAuthorityRole(SETTINGS_AUTH, ROLES, SETTINGS_AUTH)).toBe("SETTINGS_AUTHORITY");
    expect(resolveAuthorityRole("00".repeat(28), ROLES, SETTINGS_AUTH)).toBe("UNPRIVILEGED");

    const prev = globalThis.window;
    Object.defineProperty(globalThis, "window", {
      value: {
        cardano: {
          nami: { key: "nami", name: "Nami", enable: async () => ({}) },
          lace: { key: "lace", name: "Lace", enable: async () => ({}) },
        },
      },
      configurable: true,
    });
    expect(discoverCip30Wallets()[0].key).toBe("lace");
    Object.defineProperty(globalThis, "window", { value: prev, configurable: true });
  });
});

describe("QA007-06 / FC025–FC027: Ambiguous Submission Lock, Reconciliation & Public Manifest Guard", () => {
  it("FC025–FC027: retains double-submit lock while Submission Unknown and releases only on Confirmed reconciliation", async () => {
    const guard = new TransactionLifecycleGuard();
    const txHash = "a".repeat(64);
    const utxoRef = `${"b".repeat(64)}#0`;

    expect(guard.acquireLock(txHash, utxoRef).ok).toBe(true);

    // Timeout during submission -> markSubmissionUnknown keeps lock active!
    guard.markSubmissionUnknown(txHash, utxoRef);
    expect(guard.isLocked(txHash, utxoRef)).toBe(true);
    const retryAttempt = guard.acquireLock(txHash, utxoRef);
    expect(retryAttempt.ok).toBe(false);
    expect(retryAttempt.reason).toContain("Submission Unknown");

    // Reconcile while still pending -> lock MUST remain active
    const pendingRes = await guard.reconcileUnknownTx(txHash, utxoRef, async () => ({
      ok: true,
      state: "PENDING",
      txHash,
    }));
    expect(pendingRes.stage).toBe("Submission Unknown");
    expect(pendingRes.canSafelyRetry).toBe(false);
    expect(guard.isLocked(txHash, utxoRef)).toBe(true);

    // Reconcile once confirmed -> transitions to Confirmed and releases lock cleanly
    const confRes = await guard.reconcileUnknownTx(txHash, utxoRef, async () => ({
      ok: true,
      state: "CONFIRMED",
      txHash,
      blockHeight: 5514400,
    }));
    expect(confRes.stage).toBe("Confirmed");
    expect(confRes.detail).toContain("5514400");
    expect(guard.isLocked(txHash, utxoRef)).toBe(false);
  });

  it("QA007-03: rejects imported manifests containing private keys or tokens and preserves BigInt serialization", () => {
    expect(() =>
      parseImportedManifestJson(JSON.stringify({ policyId: "aa", mnemonic: "word1 word2" })),
    ).toThrow(/no secrets/i);
    expect(JSON.parse(safeJsonStringify({ zero: 0n, huge: 45_000_000_000_000_000n }))).toEqual({
      zero: "0",
      huge: "45000000000000000",
    });
    expect(parseAdaToLovelace("1000.5")).toBe(1_000_500_000n);
    expect(formatLovelaceToAda("1000500000", 2)).toBe("1,000.50");
    expect(preprodExplorerTxUrl("not-a-hash")).toBe("#");
    expect(preprodExplorerAddressUrl("javascript:alert(1)")).toBe("#");
    expect(preprodExplorerPolicyUrl("a209eb7629301efdc7dea49dd9d02e6c7e7824dec23c13b14d986bd9")).toContain(
      "https://preprod.cardanoscan.io/tokenPolicy/",
    );
  });
});
