export type RejectionCategory =
  | "BFF_POLICY_REJECTION"
  | "OFFCHAIN_VALIDATION"
  | "SDK_REJECTION"
  | "LEDGER_PHASE1"
  | "VALIDATOR_PHASE2"
  | "INSUFFICIENT_FUNDS"
  | "PROVIDER_ERROR"
  | "NETWORK_TIMEOUT"
  | "UNKNOWN";

export type ClassifiedError = {
  category: RejectionCategory;
  sanitizedMessage: string;
};

/**
 * Redact potential bearer tokens or JWTs from error strings prior to logging
 * or storing in evidence reports.
 */
export function sanitizeErrorMessage(raw: string): string {
  return raw
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]")
    .replace(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[REDACTED_JWT]")
    .replace(/\b(ghp_|gho_|github_pat_)[A-Za-z0-9_]{10,}/g, "[REDACTED_GH_TOKEN]")
    .slice(0, 600);
}

function extractErrorText(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === "string") return err;
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}

/**
 * Deterministically classify an error so network, timeout, builder, or funding
 * failures can never be misreported as on-chain validator rejections.
 */
export function classifyError(err: unknown): ClassifiedError {
  const sanitizedMessage = sanitizeErrorMessage(extractErrorText(err));
  const msg = sanitizedMessage.toLowerCase();

  // 1. Plutus Phase-2 script evaluation failures
  if (
    msg.includes("script evaluation failed") ||
    msg.includes("error evaluated") ||
    msg.includes("evaluationfailure") ||
    msg.includes("scriptwitnessnotvalidatingutxow") ||
    msg.includes("validationtagmismatch") ||
    msg.includes("exunits") ||
    (msg.includes("spent budget") && msg.includes("failed")) ||
    msg.includes("plutus script failed")
  ) {
    return { category: "VALIDATOR_PHASE2", sanitizedMessage };
  }

  // 2. Cardano Ledger Phase-1 validation failures
  if (
    msg.includes("the ledger refused the transaction") ||
    msg.includes("badinputsutxo") ||
    msg.includes("all inputs are spent") ||
    msg.includes("valuenotconservedutxo") ||
    msg.includes("outsidevalidityintervalutxo") ||
    msg.includes("missingvkeywitnessesutxow") ||
    msg.includes("feetoosmallutxo") ||
    msg.includes("outputtoosmallutxo") ||
    msg.includes("unknown transaction input") ||
    msg.includes("collateral")
  ) {
    return { category: "LEDGER_PHASE1", sanitizedMessage };
  }

  // 3. Explicit BFF policy rejections (never reached ledger or evaluator)
  if (
    msg.includes("server policy violation") ||
    msg.includes("public_instance_protected") ||
    msg.includes("public_settings_protected") ||
    msg.includes("preflight_store_saturated") ||
    msg.includes("utxo_input_contention") ||
    msg.includes("collateral_contention")
  ) {
    return { category: "BFF_POLICY_REJECTION", sanitizedMessage };
  }

  // 4. Explicit off-chain validation / network gate rejections
  if (
    msg.includes("network gate") ||
    msg.includes("mainnet is strictly prohibited") ||
    msg.includes("preview is rejected") ||
    msg.includes("manifest verification failed") ||
    msg.includes("invalid vaultdatum") ||
    msg.includes("invalid payment credential") ||
    msg.includes("requires a valid") ||
    msg.includes("ambiguous provider")
  ) {
    return { category: "OFFCHAIN_VALIDATION", sanitizedMessage };
  }

  // 5. Off-chain SDK / transaction builder rejections (before ledger submission)
  if (
    msg.includes("mesh") ||
    msg.includes("txbuilder") ||
    msg.includes("coin selection") ||
    msg.includes("change address") ||
    msg.includes("failed to build") ||
    msg.includes("serialization")
  ) {
    return { category: "SDK_REJECTION", sanitizedMessage };
  }

  // 4. Insufficient wallet / UTxO funds
  if (
    msg.includes("insufficient") ||
    msg.includes("not enough ada") ||
    msg.includes("no utxos found") ||
    msg.includes("utxo fully depleted")
  ) {
    return { category: "INSUFFICIENT_FUNDS", sanitizedMessage };
  }

  // 5. Network timeouts
  if (
    msg.includes("timed out") ||
    msg.includes("timeout") ||
    msg.includes("etimedout") ||
    msg.includes("aborterror")
  ) {
    return { category: "NETWORK_TIMEOUT", sanitizedMessage };
  }

  // 6. External provider HTTP / transport errors
  if (
    msg.includes("status\":403") ||
    msg.includes("status\":429") ||
    msg.includes("status\":500") ||
    msg.includes("status\":502") ||
    msg.includes("status\":503") ||
    msg.includes("status\":504") ||
    msg.includes("http 403") ||
    msg.includes("http 429") ||
    msg.includes("http 5") ||
    msg.includes("econnrefused") ||
    msg.includes("enotfound") ||
    msg.includes("fetch failed") ||
    msg.includes("topup failed")
  ) {
    return { category: "PROVIDER_ERROR", sanitizedMessage };
  }

  return { category: "UNKNOWN", sanitizedMessage };
}

/**
 * Execute an adversarial/negative action and assert that it fails with one of
 * the explicitly expected rejection categories (closing RUN005 OBS01).
 */
export async function expectClassifiedRejection(
  fn: () => Promise<unknown>,
  expected: RejectionCategory | RejectionCategory[],
): Promise<ClassifiedError> {
  const allowed = Array.isArray(expected) ? expected : [expected];
  try {
    await fn();
  } catch (err) {
    const classified = classifyError(err);
    if (!allowed.includes(classified.category)) {
      throw new Error(
        `Expected rejection category [${allowed.join(", ")}] but got ${classified.category}: ${classified.sanitizedMessage}`,
      );
    }
    return classified;
  }
  throw new Error(
    `Expected rejection [${allowed.join(", ")}] but operation unexpectedly succeeded`,
  );
}
