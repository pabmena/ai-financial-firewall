import { describe, expect, it } from "vitest";

import {
  discoverCip30Wallets,
  parseCardanoAddress,
  resolveAuthorityRole,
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
import type { TransactionReviewPayload, VaultRolesPublic } from "../src/domain/types";
import { TransactionLifecycleGuard } from "../src/services/lifecycle";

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

  it("FE015: handles zero MAOB budget cleanly", () => {
    const res = simulateFinancialExposure("1000", "0");
    expect(res.valid).toBe(true);
    expect(res.ordinaryExposureLovelace).toBe(0n);
    expect(res.capitalOutsideBudgetLovelace).toBe(1_000_000_000n);
    expect(res.percentageOutsideBudget).toBe("100.00");
  });

  it("FE016: handles budget equal to capital", () => {
    const res = simulateFinancialExposure("1000", "1000");
    expect(res.valid).toBe(true);
    expect(res.ordinaryExposureLovelace).toBe(1_000_000_000n);
    expect(res.capitalOutsideBudgetLovelace).toBe(0n);
    expect(res.percentageOutsideBudget).toBe("0.00");
  });

  it("FE017: caps ordinary exposure at capital when MAOB > capital and emits warning", () => {
    const res = simulateFinancialExposure("500", "1200");
    expect(res.valid).toBe(true);
    expect(res.ordinaryExposureLovelace).toBe(500_000_000n);
    expect(res.capitalOutsideBudgetLovelace).toBe(0n);
    expect(res.percentageOutsideBudget).toBe("0.00");
    expect(res.warning).toContain("exceeds Treasury Capital");
  });

  it("FE018: handles zero capital, negative/invalid values, and 6-decimal lovelace precision", () => {
    const zeroCap = simulateFinancialExposure("0", "100");
    expect(zeroCap.valid).toBe(true);
    expect(zeroCap.percentageOutsideBudget).toBe("0.00");
    expect(zeroCap.warning).toContain("0 tADA");

    expect(simulateFinancialExposure("-100", "50").valid).toBe(false);
    expect(simulateFinancialExposure("100", "-1").valid).toBe(false);
    expect(simulateFinancialExposure("abc", "10").valid).toBe(false);

    const exact = simulateFinancialExposure("1000.000001", "0.000001");
    expect(exact.valid).toBe(true);
    expect(exact.capitalOutsideBudgetLovelace).toBe(1_000_000_000n);
  });
});

describe("FE024–FE030: Address Parsing, Network Tag & Authority Resolution", () => {
  it("extracts exact payment key hash and network tag from Preprod Bech32 addresses", () => {
    const opAddr =
      "addr_test1qqf9a7fun94zyq0ks4dhftfv4qu5zt0r45cfa8z2m7zchyxarwvkeegacecss56lhcyjrpm7r8ndd7swhw9s4qr9z45s3sdxd9";
    const parsed = parseCardanoAddress(opAddr);
    expect(parsed.networkTag).toBe(0);
    expect(parsed.paymentKeyHash).toBe(ROLES.operatorKeyHash);
    expect(resolveAuthorityRole(parsed.paymentKeyHash, ROLES, SETTINGS_AUTH)).toBe("OPERATOR");
  });

  it("resolves all four independent authorities and unprivileged wallets accurately", () => {
    expect(resolveAuthorityRole(ROLES.operatorKeyHash, ROLES, SETTINGS_AUTH)).toBe("OPERATOR");
    expect(resolveAuthorityRole(ROLES.renewalAuthorityKeyHash, ROLES, SETTINGS_AUTH)).toBe(
      "RENEWAL_AUTHORITY",
    );
    expect(resolveAuthorityRole(ROLES.recoveryAuthorityKeyHash, ROLES, SETTINGS_AUTH)).toBe(
      "RECOVERY_AUTHORITY",
    );
    expect(resolveAuthorityRole(SETTINGS_AUTH, ROLES, SETTINGS_AUTH)).toBe("SETTINGS_AUTHORITY");
    expect(resolveAuthorityRole("00".repeat(28), ROLES, SETTINGS_AUTH)).toBe("UNPRIVILEGED");
    expect(resolveAuthorityRole(null, ROLES, SETTINGS_AUTH)).toBe("READ_ONLY");
  });

  it("prioritizes Lace first in CIP-30 discovery", () => {
    const prev = globalThis.window;
    Object.defineProperty(globalThis, "window", {
      value: {
        cardano: {
          nami: { key: "nami", name: "Nami", enable: async () => ({}) },
          lace: { key: "lace", name: "Lace", enable: async () => ({}) },
          eternl: { key: "eternl", name: "Eternl", enable: async () => ({}) },
        },
      },
      configurable: true,
    });
    const wallets = discoverCip30Wallets();
    expect(wallets[0].key).toBe("lace");
    expect(wallets[0].isPreferred).toBe(true);
    Object.defineProperty(globalThis, "window", { value: prev, configurable: true });
  });
});

describe("FE046 & FE063: Lifecycle Guard, Integrity Lock & BigInt Serialization", () => {
  it("prevents double submission and post-review parameter tampering", () => {
    const guard = new TransactionLifecycleGuard();
    const txHash = "a".repeat(64);
    const utxoRef = `${"b".repeat(64)}#0`;

    expect(guard.acquireLock(txHash, utxoRef).ok).toBe(true);
    expect(guard.acquireLock(txHash, utxoRef).ok).toBe(false);
    expect(guard.acquireLock("c".repeat(64), utxoRef).ok).toBe(false);

    const reviewed: TransactionReviewPayload = {
      operation: "spend",
      operationLabel: "Spend",
      reviewState: "READY_FOR_SIGNATURE",
      requiredAuthority: "OPERATOR",
      connectedAuthority: "OPERATOR",
      amountLovelace: "40000000",
      recipientAddress: "addr_test1qq6779ey54gke5s0k9rjdpe64kwquvqkqa3snmu7ryed24j7qknavkgqr2al3fetjev883yrrljmpa4k9ukftfquq33q5u9vcp",
      vaultAddress: "addr_test1wz3qn6mk9ycpalw8m6jfmkws9ek8u7pymmprcya3fkvxhkg2f75le",
      vaultUtxoRef: utxoRef,
      capitalBeforeLovelace: "1000000000",
      capitalProjectedLovelace: "960000000",
      maobBeforeLovelace: "100000000",
      maobProjectedLovelace: "60000000",
      epochBefore: "1",
      epochProjected: "1",
      estimatedFeeLovelace: "415000",
      protocolStatus: "OPERATIONAL",
      evaluation: { kind: "PLUTUS_V3_REAL", passed: true, message: "ok" },
      warnings: [],
      txHash,
    };

    expect(
      guard.verifyReviewIntegrity(reviewed, {
        operation: "spend",
        amountLovelace: "40000000",
        recipientAddress: reviewed.recipientAddress,
        vaultUtxoRef: utxoRef,
        txHash,
      }).ok,
    ).toBe(true);

    // Tampered amount or recipient after review MUST be blocked
    expect(
      guard.verifyReviewIntegrity(reviewed, {
        operation: "spend",
        amountLovelace: "99000000",
        recipientAddress: reviewed.recipientAddress,
        vaultUtxoRef: utxoRef,
        txHash,
      }).ok,
    ).toBe(false);

    guard.releaseLock(txHash, utxoRef);
    expect(guard.acquireLock(txHash, utxoRef).ok).toBe(true);
  });

  it("serializes BigInt values and builds safe Preprod explorer URLs only", () => {
    const s = safeJsonStringify({ zero: 0n, huge: 45_000_000_000_000_000n, arr: [1n, 2n] });
    expect(JSON.parse(s)).toEqual({ zero: "0", huge: "45000000000000000", arr: ["1", "2"] });
    expect(parseAdaToLovelace("1000.5")).toBe(1_000_500_000n);
    expect(formatLovelaceToAda("1000500000", 2)).toBe("1,000.50");
    expect(preprodExplorerTxUrl("not-a-hash")).toBe("#");
    expect(preprodExplorerAddressUrl("javascript:alert(1)")).toBe("#");
    expect(preprodExplorerPolicyUrl("a209eb7629301efdc7dea49dd9d02e6c7e7824dec23c13b14d986bd9")).toContain(
      "https://preprod.cardanoscan.io/tokenPolicy/",
    );
  });
});
