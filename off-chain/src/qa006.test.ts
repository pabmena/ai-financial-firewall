import type { UTxO } from "@meshsdk/core";
import { describe, expect, it } from "vitest";

import {
  assessCollateralSafety,
  formatLovelaceToAda,
  normalizeBigInts,
  parseAdaToLovelace,
  safeJsonStringify,
  type VaultDeploymentManifest,
} from "./index.js";

function makeUtxo(
  txHash: string,
  outputIndex: number,
  lovelace: string,
  extraAssets: Array<{ unit: string; quantity: string }> = [],
): UTxO {
  return {
    input: { txHash, outputIndex },
    output: {
      address: "addr_test1qpw0a9ync8xyjqgak0h04l5wd4t7gp68thkqsz5994lacsrrx9n5plmqhjf3pg9mc6q06keefx3nytkdxaqmphjn7uxs5c6uq9",
      amount: [{ unit: "lovelace", quantity: lovelace }, ...extraAssets],
    },
  };
}

describe("QA006-02: BigInt Serialization & Exact Integer Lovelace Arithmetic", () => {
  it("serializes positive BigInt, zero, huge monetary lovelace, nested objects, and arrays without throwing", () => {
    const payload = {
      zero: 0n,
      positive: 40_000_000n,
      maxTreasuryLovelace: 45_000_000_000_000_000n, // 45B ADA in lovelace (> Number.MAX_SAFE_INTEGER)
      nested: {
        datum: {
          stateVersion: 1n,
          epoch: 2n,
          initialBudget: 100_000_000n,
          remainingBudget: 0n,
        },
        fees: [168_141n, 415_752n, 418_597n],
      },
      mixedArray: [1n, "ok", { deep: [0n, 999_999_999_999_999n] }],
    };

    const json = safeJsonStringify(payload, 2);
    expect(json).not.toContain("Do not know how to serialize a BigInt");

    const parsed = JSON.parse(json) as {
      zero: string;
      positive: string;
      maxTreasuryLovelace: string;
      nested: { datum: { remainingBudget: string }; fees: string[] };
      mixedArray: [string, string, { deep: string[] }];
    };

    expect(parsed.zero).toBe("0");
    expect(parsed.positive).toBe("40000000");
    expect(parsed.maxTreasuryLovelace).toBe("45000000000000000");
    expect(BigInt(parsed.maxTreasuryLovelace)).toBe(45_000_000_000_000_000n);
    expect(parsed.nested.datum.remainingBudget).toBe("0");
    expect(parsed.nested.fees).toEqual(["168141", "415752", "418597"]);
    expect(parsed.mixedArray[2].deep).toEqual(["0", "999999999999999"]);
  });

  it("supports manifest serialization, report export, and exact BigInt round-trip", () => {
    const manifestReport = {
      exportedAtUtc: "2026-12-10T22:00:00Z",
      manifest: {
        schemaVersion: "1.0.0",
        instanceRole: "demo_vault",
        network: "preprod",
        networkMagic: 1,
        initialCapitalLovelace: "1000000000",
        initialBudgetLovelace: "100000000",
      } as Partial<VaultDeploymentManifest>,
      liveCheck: {
        capitalLovelace: 1_000_000_000n,
        remainingBudgetLovelace: 100_000_000n,
        epoch: 1n,
        discrepancyLovelace: 0n,
      },
    };

    const normalized = normalizeBigInts(manifestReport);
    const json = safeJsonStringify(normalized);
    const roundTripped = JSON.parse(json) as {
      liveCheck: {
        capitalLovelace: string;
        remainingBudgetLovelace: string;
        epoch: string;
        discrepancyLovelace: string;
      };
    };

    expect(BigInt(roundTripped.liveCheck.capitalLovelace)).toBe(1_000_000_000n);
    expect(BigInt(roundTripped.liveCheck.remainingBudgetLovelace)).toBe(100_000_000n);
    expect(BigInt(roundTripped.liveCheck.epoch)).toBe(1n);
    expect(BigInt(roundTripped.liveCheck.discrepancyLovelace)).toBe(0n);
  });

  it("parses and formats ADA/lovelace without IEEE-754 floating-point drift", () => {
    expect(parseAdaToLovelace("0")).toBe(0n);
    expect(parseAdaToLovelace("1000")).toBe(1_000_000_000n);
    expect(parseAdaToLovelace("7709.494389")).toBe(7_709_494_389n);
    expect(parseAdaToLovelace("0.000001")).toBe(1n);
    expect(formatLovelaceToAda(7_709_494_389n)).toBe("7,709.494389");
    expect(formatLovelaceToAda(0n)).toBe("0.000000");
    expect(() => parseAdaToLovelace("-5")).toThrow();
    expect(() => parseAdaToLovelace("1.1234567")).toThrow();
    expect(() => parseAdaToLovelace("abc")).toThrow();
  });
});

describe("QA006-01 & FE058: Pure-ADA Collateral Safety Guard", () => {
  it("isolates a dedicated pure-ADA collateral UTxO from ordinary operational UTxOs", () => {
    const utxos = [
      makeUtxo("aaaa".repeat(16), 0, "10000000"),
      makeUtxo("bbbb".repeat(16), 1, "80000000"),
    ];
    const result = assessCollateralSafety(utxos);
    expect(result.ok).toBe(true);
    expect(result.selectedCollateralRef).toBe(`${"aaaa".repeat(16)}#0`);
    expect(result.selectedCollateralLovelace).toBe("10000000");
    expect(result.hasDedicatedRecommendedCollateral).toBe(true);
    expect(result.operationalUtxos).toHaveLength(1);
    expect(result.operationalUtxos[0].input.txHash).toBe("bbbb".repeat(16));
  });

  it("accurately assesses the real Preprod settings_authority UTxO pair (8.19 tADA + 27.34 tADA)", () => {
    const utxos = [
      makeUtxo("bc640e5ef43faefe8fb2fe4d46596a509e021498bbe20de43614fb6be39a57ee", 1, "8189939"),
      makeUtxo("b358efce46f95a397d504ce2331c9787a198f3f509f741f43e759dd0c7ffc7f0", 1, "27342933"),
    ];
    const result = assessCollateralSafety(utxos);
    expect(result.ok).toBe(true);
    expect(result.selectedCollateralLovelace).toBe("8189939");
    expect(result.hasDedicatedRecommendedCollateral).toBe(false);
    expect(result.operationalBalanceLovelace).toBe("27342933");
  });

  it("rejects wallets containing only token-carrying UTxOs or insufficient collateral", () => {
    const tokenOnly = [
      makeUtxo("cccc".repeat(16), 0, "15000000", [{ unit: "deadbeef01", quantity: "1" }]),
    ];
    expect(assessCollateralSafety(tokenOnly).ok).toBe(false);

    const singleUtxoOnly = [makeUtxo("dddd".repeat(16), 0, "10000000")];
    const singleCheck = assessCollateralSafety(singleUtxoOnly);
    expect(singleCheck.ok).toBe(false);
    expect(singleCheck.reason).toContain("cannot be isolated safely");
  });
});
