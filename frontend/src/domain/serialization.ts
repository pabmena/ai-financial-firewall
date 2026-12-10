export const LOVELACE_PER_ADA = 1_000_000n;

export function safeJsonStringify(value: unknown, space?: number): string {
  return JSON.stringify(
    value,
    (_key, v) => (typeof v === "bigint" ? v.toString() : v),
    space,
  );
}

/**
 * Parse decimal ADA input into exact integer lovelace using BigInt only
 * (zero floating-point rounding drift).
 */
export function parseAdaToLovelace(input: string): bigint {
  const trimmed = input.trim().replace(/,/g, "");
  if (!/^\d+(\.\d{1,6})?$/.test(trimmed)) {
    throw new Error(
      "Amount must be a non-negative decimal with up to 6 decimal places.",
    );
  }
  const [whole, frac = ""] = trimmed.split(".");
  return BigInt(whole) * LOVELACE_PER_ADA + BigInt(frac.padEnd(6, "0"));
}

export function formatLovelaceToAda(
  lovelace: bigint | string,
  decimals = 2,
): string {
  const val = typeof lovelace === "string" ? BigInt(lovelace) : lovelace;
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const whole = abs / LOVELACE_PER_ADA;
  const frac = (abs % LOVELACE_PER_ADA).toString().padStart(6, "0");
  const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  if (decimals <= 0) return `${neg ? "-" : ""}${wholeFormatted}`;
  return `${neg ? "-" : ""}${wholeFormatted}.${frac.slice(0, Math.min(decimals, 6))}`;
}

export function formatShortHash(value: string | null | undefined, head = 10, tail = 8): string {
  if (!value) return "—";
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

export function preprodExplorerTxUrl(txHash: string): string {
  if (!/^[0-9a-f]{64}$/i.test(txHash)) return "#";
  return `https://preprod.cardanoscan.io/transaction/${txHash}`;
}

export function preprodExplorerAddressUrl(address: string): string {
  if (!/^addr_test1[0-9a-z]{20,120}$/.test(address)) return "#";
  return `https://preprod.cardanoscan.io/address/${address}`;
}

export function preprodExplorerPolicyUrl(policyId: string): string {
  if (!/^[0-9a-f]{56}$/i.test(policyId)) return "#";
  return `https://preprod.cardanoscan.io/tokenPolicy/${policyId}`;
}
