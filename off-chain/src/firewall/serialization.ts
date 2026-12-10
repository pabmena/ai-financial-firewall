/**
 * Deterministic BigInt-safe JSON serialization and integer lovelace helpers
 * (addresses RUN006 QA006-02 without floating-point monetary arithmetic).
 */

export const LOVELACE_PER_ADA = 1_000_000n;

export function bigIntJsonReplacer(_key: string, value: unknown): unknown {
  return typeof value === "bigint" ? value.toString() : value;
}

export function safeJsonStringify(value: unknown, space?: number): string {
  return JSON.stringify(value, bigIntJsonReplacer, space);
}

/**
 * Recursively convert BigInt leaves to decimal strings while preserving
 * nested object/array structures for JSON export and round-trip verification.
 */
export function normalizeBigInts<T>(value: T): unknown {
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return value.map((item) => normalizeBigInts(item));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = normalizeBigInts(v);
    }
    return out;
  }
  return value;
}

/**
 * Parse a decimal ADA string (up to 6 decimal places) into exact integer lovelace
 * without using IEEE-754 floating-point multiplication.
 */
export function parseAdaToLovelace(input: string): bigint {
  const trimmed = input.trim();
  if (!/^\d+(\.\d{1,6})?$/.test(trimmed)) {
    throw new Error(
      `Invalid ADA amount "${input}": must be a non-negative decimal with at most 6 decimal places.`,
    );
  }
  const [wholePart, fracPart = ""] = trimmed.split(".");
  const paddedFrac = fracPart.padEnd(6, "0");
  return BigInt(wholePart) * LOVELACE_PER_ADA + BigInt(paddedFrac);
}

/**
 * Format exact integer lovelace as decimal ADA string using BigInt division only.
 */
export function formatLovelaceToAda(
  lovelace: bigint | string,
  decimals = 6,
): string {
  const raw = typeof lovelace === "string" ? BigInt(lovelace) : lovelace;
  const negative = raw < 0n;
  const abs = negative ? -raw : raw;
  const whole = abs / LOVELACE_PER_ADA;
  const frac = (abs % LOVELACE_PER_ADA).toString().padStart(6, "0");
  const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const clippedFrac = decimals <= 0 ? "" : `.${frac.slice(0, Math.min(decimals, 6))}`;
  return `${negative ? "-" : ""}${wholeFormatted}${clippedFrac}`;
}
