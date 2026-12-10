import type { UTxO } from "@meshsdk/core";

import { utxoLovelace } from "./contract.js";

export const DEFAULT_MIN_COLLATERAL_LOVELACE = 5_000_000n;
export const RECOMMENDED_COLLATERAL_LOVELACE = 10_000_000n;

export type CollateralAssessment = {
  ok: boolean;
  reason?: string;
  selectedCollateral: UTxO | null;
  selectedCollateralRef: string | null;
  selectedCollateralLovelace: string;
  operationalUtxos: UTxO[];
  operationalBalanceLovelace: string;
  pureAdaUtxoCount: number;
  totalUtxoCount: number;
  hasDedicatedRecommendedCollateral: boolean;
};

export function isPureAdaUtxo(utxo: UTxO): boolean {
  return utxo.output.amount.every((a) => a.unit === "lovelace");
}

export function utxoRef(utxo: UTxO): string {
  return `${utxo.input.txHash}#${utxo.input.outputIndex}`;
}

/**
 * Evaluate wallet UTxOs for safe Plutus V3 collateral availability and isolate
 * the chosen collateral UTxO from ordinary operational inputs (QA006-01 & FE058).
 *
 * Rules:
 * - Collateral MUST be pure ADA (no native tokens / NFTs).
 * - Collateral MUST meet `minCollateralLovelace` (default 5 tADA; recommended 10 tADA).
 * - At least one separate operational UTxO MUST remain available to fund fees/outputs
 *   so the dedicated collateral UTxO is never consumed as an ordinary seed/fee input.
 */
export function assessCollateralSafety(
  utxos: UTxO[],
  options?: {
    minCollateralLovelace?: bigint;
    requiredOperationalLovelace?: bigint;
    excludeRefs?: string[];
  },
): CollateralAssessment {
  const minCollateral = options?.minCollateralLovelace ?? DEFAULT_MIN_COLLATERAL_LOVELACE;
  const requiredOp = options?.requiredOperationalLovelace ?? 2_000_000n;
  const excluded = new Set(options?.excludeRefs ?? []);

  const candidates = utxos.filter((u) => !excluded.has(utxoRef(u)));
  const pureAda = candidates
    .filter(isPureAdaUtxo)
    .sort((a, b) => {
      const diff = utxoLovelace(a) - utxoLovelace(b);
      return diff < 0n ? -1 : diff > 0n ? 1 : 0;
    });

  // Prefer the smallest pure-ADA UTxO that meets the minimum collateral threshold
  // (e.g. a dedicated 5-10 tADA UTxO), keeping larger UTxOs for operational funding.
  const eligible = pureAda.filter((u) => utxoLovelace(u) >= minCollateral);

  if (eligible.length === 0) {
    return {
      ok: false,
      reason: `No pure-ADA UTxO >= ${minCollateral.toString()} lovelace available for Plutus V3 collateral.`,
      selectedCollateral: null,
      selectedCollateralRef: null,
      selectedCollateralLovelace: "0",
      operationalUtxos: candidates,
      operationalBalanceLovelace: candidates
        .reduce((acc, u) => acc + utxoLovelace(u), 0n)
        .toString(),
      pureAdaUtxoCount: pureAda.length,
      totalUtxoCount: candidates.length,
      hasDedicatedRecommendedCollateral: false,
    };
  }

  const chosen =
    eligible.find((u) => utxoLovelace(u) === RECOMMENDED_COLLATERAL_LOVELACE) ??
    eligible[0];
  const chosenRef = utxoRef(chosen);
  const operational = candidates.filter((u) => utxoRef(u) !== chosenRef);
  const operationalBalance = operational.reduce((acc, u) => acc + utxoLovelace(u), 0n);

  if (operational.length === 0 || operationalBalance < requiredOp) {
    return {
      ok: false,
      reason: `Collateral UTxO ${chosenRef} cannot be isolated safely: remaining operational balance (${operationalBalance.toString()} lovelace) is below required ${requiredOp.toString()} lovelace. Split a dedicated pure-ADA collateral UTxO first.`,
      selectedCollateral: chosen,
      selectedCollateralRef: chosenRef,
      selectedCollateralLovelace: utxoLovelace(chosen).toString(),
      operationalUtxos: operational,
      operationalBalanceLovelace: operationalBalance.toString(),
      pureAdaUtxoCount: pureAda.length,
      totalUtxoCount: candidates.length,
      hasDedicatedRecommendedCollateral:
        utxoLovelace(chosen) >= RECOMMENDED_COLLATERAL_LOVELACE,
    };
  }

  return {
    ok: true,
    selectedCollateral: chosen,
    selectedCollateralRef: chosenRef,
    selectedCollateralLovelace: utxoLovelace(chosen).toString(),
    operationalUtxos: operational,
    operationalBalanceLovelace: operationalBalance.toString(),
    pureAdaUtxoCount: pureAda.length,
    totalUtxoCount: candidates.length,
    hasDedicatedRecommendedCollateral:
      utxoLovelace(chosen) >= RECOMMENDED_COLLATERAL_LOVELACE,
  };
}
