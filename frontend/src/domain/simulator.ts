import { parseAdaToLovelace } from "./serialization";

export interface ExposureSimulationResult {
  valid: boolean;
  error?: string;
  warning?: string;
  capitalLovelace: bigint;
  maobLovelace: bigint;
  unboundedExposureLovelace: bigint;
  ordinaryExposureLovelace: bigint;
  capitalOutsideBudgetLovelace: bigint;
  percentageOutsideBudget: string;
  percentageOrdinaryExposure: string;
  outsideBasisPoints: number;
}

/**
 * Pure local mathematical simulator (RUN007-F02).
 * Uses exact BigInt lovelace arithmetic and NEVER performs blockchain transactions.
 *
 * Formulas:
 * - ordinaryExposure = min(capital, availableMaob)
 * - capitalOutsideBudget = capital - ordinaryExposure
 * - percentageOutsideBudget = (capitalOutsideBudget / capital) * 100
 */
export function simulateFinancialExposure(
  capitalAdaInput: string,
  maobAdaInput: string,
): ExposureSimulationResult {
  const zeroResult = (error: string): ExposureSimulationResult => ({
    valid: false,
    error,
    capitalLovelace: 0n,
    maobLovelace: 0n,
    unboundedExposureLovelace: 0n,
    ordinaryExposureLovelace: 0n,
    capitalOutsideBudgetLovelace: 0n,
    percentageOutsideBudget: "0.00",
    percentageOrdinaryExposure: "0.00",
    outsideBasisPoints: 0,
  });

  if (!capitalAdaInput.trim() || !maobAdaInput.trim()) {
    return zeroResult("Enter valid non-negative ADA values for both Capital and MAOB.");
  }

  let capital: bigint;
  let maob: bigint;
  try {
    capital = parseAdaToLovelace(capitalAdaInput);
  } catch {
    return zeroResult("Invalid Treasury Capital: enter a non-negative decimal (max 6 decimals).");
  }
  try {
    maob = parseAdaToLovelace(maobAdaInput);
  } catch {
    return zeroResult("Invalid Authorized Ordinary Budget: enter a non-negative decimal (max 6 decimals).");
  }

  // Max realistic Cardano supply guard (45B ADA)
  const MAX_SUPPLY_LOVELACE = 45_000_000_000_000_000n;
  if (capital > MAX_SUPPLY_LOVELACE || maob > MAX_SUPPLY_LOVELACE) {
    return zeroResult("Entered value exceeds maximum Cardano supply bounds (45,000,000,000 ADA).");
  }

  if (capital === 0n) {
    return {
      valid: true,
      warning:
        "Treasury Capital is 0 tADA. Exposure and outside-budget percentage are defined as 0.00% to avoid division by zero.",
      capitalLovelace: 0n,
      maobLovelace: maob,
      unboundedExposureLovelace: 0n,
      ordinaryExposureLovelace: 0n,
      capitalOutsideBudgetLovelace: 0n,
      percentageOutsideBudget: "0.00",
      percentageOrdinaryExposure: "0.00",
      outsideBasisPoints: 0,
    };
  }

  const ordinaryExposure = maob < capital ? maob : capital;
  const capitalOutsideBudget = capital - ordinaryExposure;
  const warning =
    maob > capital
      ? "Authorized Ordinary Budget exceeds Treasury Capital. Effective ordinary exposure is capped at min(capital, MAOB) = Treasury Capital."
      : undefined;

  // Exact integer basis points (10000 bp = 100.00%) using BigInt rounding
  const outsideBpBig = (capitalOutsideBudget * 10_000n + capital / 2n) / capital;
  const outsideBp = Number(outsideBpBig);
  const exposureBp = 10_000 - outsideBp;

  const fmtBp = (bp: number) => `${Math.floor(bp / 100)}.${String(bp % 100).padStart(2, "0")}`;

  return {
    valid: true,
    warning,
    capitalLovelace: capital,
    maobLovelace: maob,
    unboundedExposureLovelace: capital,
    ordinaryExposureLovelace: ordinaryExposure,
    capitalOutsideBudgetLovelace: capitalOutsideBudget,
    percentageOutsideBudget: fmtBp(outsideBp),
    percentageOrdinaryExposure: fmtBp(exposureBp),
    outsideBasisPoints: outsideBp,
  };
}
