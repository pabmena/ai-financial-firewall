import crypto from "node:crypto";

import type {
  DataProvenance,
  RiskFactor,
  RiskRecommendation,
  RiskSeverity,
  RiskSignalCode,
} from "../../src/domain/types.js";
import type { DeterministicRiskInput, DeterministicRiskOutput } from "./types.js";

const LOVELACE_PER_ADA = 1_000_000n;
const MIN_HISTORY_FOR_BASELINE = 3;
const VELOCITY_WINDOW_MS = 60 * 60 * 1000; // 60 min
const REJECTED_WINDOW_MS = 30 * 60 * 1000; // 30 min
const STALE_DATA_THRESHOLD_MS = 120_000; // 120s

function bps(numerator: bigint, denominator: bigint): bigint {
  if (denominator <= 0n) return numerator > 0n ? 100_000n : 0n;
  return (numerator * 10_000n) / denominator;
}

function formatBpsPct(valBps: bigint): string {
  const clamped = valBps > 999_999n ? 999_999n : valBps;
  const whole = clamped / 100n;
  const frac = clamped % 100n;
  return `${whole.toString()}.${frac.toString().padStart(2, "0")}%`;
}

function formatAdaInt(lovelace: bigint): string {
  const whole = lovelace / LOVELACE_PER_ADA;
  const frac = (lovelace % LOVELACE_PER_ADA) / 10_000n;
  return `${whole.toString()}.${frac.toString().padStart(2, "0")} tADA`;
}

export function computeAssessmentFingerprint(input: {
  vaultPolicyId: string;
  authorizationEpoch: string;
  operation: string;
  requestedAmountLovelace: string;
  remainingMaobLovelace: string;
  vaultCapitalLovelace: string;
  recipientAddress?: string | null;
  initiatorKeyHash: string;
  vaultUtxoRef?: string | null;
  txBodyHash?: string | null;
  settingsPaused: boolean | null;
}): string {
  const canonical = [
    input.vaultPolicyId,
    input.authorizationEpoch,
    input.operation,
    input.requestedAmountLovelace,
    input.remainingMaobLovelace,
    input.vaultCapitalLovelace,
    (input.recipientAddress ?? "").trim(),
    input.initiatorKeyHash.toLowerCase(),
    input.vaultUtxoRef ?? "",
    input.txBodyHash ?? "",
    String(input.settingsPaused),
  ].join("|");
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

function scoreToSeverity(score: number): RiskSeverity {
  if (score >= 80) return "CRITICAL";
  if (score >= 55) return "HIGH";
  if (score >= 25) return "MEDIUM";
  return "LOW";
}

function pickGroupCap(group: string): number {
  switch (group) {
    case "BUDGET_PRESSURE":
      return 35;
    case "BEHAVIORAL_VELOCITY":
      return 40;
    case "HISTORICAL_ANOMALY":
      return 25;
    case "CAPITAL_IMPACT":
      return 20;
    case "ADVERSARIAL_BEHAVIOR":
      return 20;
    case "PROTOCOL_GATE":
      return 45;
    case "DATA_INTEGRITY":
      return 35;
    default:
      return 0;
  }
}

/**
 * Layer A — Deterministic Financial & Behavioral Risk Engine.
 * 100% local, BigInt integer arithmetic only, zero external dependencies,
 * anti-double-counting via correlated signal groups, explicit data provenance.
 */
export function evaluateDeterministicRisk(input: DeterministicRiskInput): DeterministicRiskOutput {
  const factors: RiskFactor[] = [];
  const dataAgeMs = Math.max(0, input.requestedAtMs - input.dataFetchedAtMs);
  const stale = input.staleUtxoDetected || dataAgeMs > STALE_DATA_THRESHOLD_MS;

  const spendHistory = input.history.filter((h) => h.operation === "spend");
  const historyCount = spendHistory.length;
  const historySufficient = historyCount >= MIN_HISTORY_FOR_BASELINE;
  const historySource: DataProvenance = historySufficient
    ? spendHistory[0].provenance
    : "INSUFFICIENT_HISTORY";

  const recentSpends = spendHistory.filter(
    (h) => input.requestedAtMs - h.timestampMs <= VELOCITY_WINDOW_MS && h.timestampMs <= input.requestedAtMs,
  );
  const recentRejects = input.rejectedAttempts.filter(
    (r) => input.requestedAtMs - r.timestampMs <= REJECTED_WINDOW_MS && r.timestampMs <= input.requestedAtMs,
  );

  const effectiveInitialMaob =
    input.initialMaobLovelace > 0n
      ? input.initialMaobLovelace
      : input.remainingMaobLovelace > 0n
        ? input.remainingMaobLovelace
        : 1n;

  // 1. MAOB_UTILIZATION_RATIO
  const maobUtilBps =
    input.operation === "spend"
      ? bps(input.requestedAmountLovelace, input.remainingMaobLovelace)
      : 0n;
  const maobExceeded =
    input.operation === "spend" &&
    (input.remainingMaobLovelace === 0n || input.requestedAmountLovelace > input.remainingMaobLovelace);
  let maobWeight = 0;
  let maobSev: RiskSeverity = "LOW";
  if (input.operation === "spend") {
    if (maobExceeded) {
      maobWeight = 35;
      maobSev = "CRITICAL";
    } else if (maobUtilBps >= 8_000n) {
      maobWeight = 24;
      maobSev = "HIGH";
    } else if (maobUtilBps >= 5_000n) {
      maobWeight = 14;
      maobSev = "MEDIUM";
    }
  }
  factors.push({
    code: "MAOB_UTILIZATION_RATIO",
    title: "MAOB Utilization Ratio",
    weight: maobWeight,
    observedValue:
      input.operation === "spend"
        ? input.remainingMaobLovelace === 0n
          ? "MAOB exhausted (0.00 tADA remaining)"
          : `${formatBpsPct(maobUtilBps)} (${formatAdaInt(input.requestedAmountLovelace)} / ${formatAdaInt(input.remainingMaobLovelace)})`
        : `N/A for ${input.operation}`,
    baselineThreshold: "MEDIUM >= 50%, HIGH >= 80%, CRITICAL > 100% remaining MAOB",
    severity: maobSev,
    dataSource: input.primarySource,
    confidence: "HIGH",
    triggered: maobWeight > 0,
    correlatedGroup: "BUDGET_PRESSURE",
    explanation: maobExceeded
      ? "Requested ordinary spend exceeds remaining epoch MAOB; Cardano Plutus V3 validator rejects this debit (INV02/INV03)."
      : maobWeight > 0
        ? "Requested debit consumes a high fraction of remaining ordinary MAOB in the current authorization epoch."
        : "Ordinary MAOB utilization is within routine single-transaction bounds.",
  });

  // 2. TREASURY_EXPOSURE_RATIO
  const treasuryBps =
    input.operation === "spend" || input.operation === "recover"
      ? bps(input.requestedAmountLovelace, input.vaultCapitalLovelace)
      : 0n;
  let treasuryWeight = 0;
  let treasurySev: RiskSeverity = "LOW";
  if (input.operation === "spend") {
    if (treasuryBps >= 5_000n) {
      treasuryWeight = 20;
      treasurySev = "CRITICAL";
    } else if (treasuryBps >= 2_500n) {
      treasuryWeight = 14;
      treasurySev = "HIGH";
    } else if (treasuryBps >= 1_000n) {
      treasuryWeight = 8;
      treasurySev = "MEDIUM";
    }
  } else if (input.operation === "recover") {
    treasuryWeight = 12;
    treasurySev = "MEDIUM";
  }
  factors.push({
    code: "TREASURY_EXPOSURE_RATIO",
    title: "Treasury Capital Exposure Ratio",
    weight: treasuryWeight,
    observedValue: `${formatBpsPct(treasuryBps)} of ${formatAdaInt(input.vaultCapitalLovelace)}`,
    baselineThreshold: "MEDIUM >= 10%, HIGH >= 25%, CRITICAL >= 50% of vault capital",
    severity: treasurySev,
    dataSource: input.primarySource,
    confidence: "HIGH",
    triggered: treasuryWeight > 0,
    correlatedGroup: "CAPITAL_IMPACT",
    explanation:
      input.operation === "recover"
        ? "Terminal recovery transfers 100% of vault capital to the immutable recovery destination and burns the state NFT."
        : treasuryWeight > 0
          ? "Operation moves a material percentage of protected treasury capital."
          : "Protected capital exposure remains bounded within routine treasury thresholds.",
  });

  // 3. RECIPIENT_NOVELTY (strictly gated on historySufficient)
  const recipient = (input.recipientAddress ?? "").trim();
  const knownRecipients = new Set(
    spendHistory.map((h) => (h.recipientAddress ?? "").trim()).filter(Boolean),
  );
  const recipientNovel =
    input.operation === "spend" &&
    Boolean(recipient) &&
    historySufficient &&
    !knownRecipients.has(recipient);
  factors.push({
    code: "RECIPIENT_NOVELTY",
    title: "Recipient Address Novelty",
    weight: recipientNovel ? 15 : 0,
    observedValue:
      input.operation !== "spend"
        ? "N/A"
        : !historySufficient
          ? `Unassessed (${historyCount}/${MIN_HISTORY_FOR_BASELINE} historical spends)`
          : recipientNovel
            ? `First-time recipient (${recipient.slice(0, 18)}...)`
            : `Known recipient (${knownRecipients.size} historical counterparties)`,
    baselineThreshold: `Flag unseen address when >= ${MIN_HISTORY_FOR_BASELINE} historical spends exist`,
    severity: recipientNovel ? "MEDIUM" : "LOW",
    dataSource: historySource,
    confidence: historySufficient ? "HIGH" : "LOW",
    triggered: recipientNovel,
    correlatedGroup: "HISTORICAL_ANOMALY",
    explanation: !historySufficient
      ? "Insufficient confirmed spend history to classify recipient novelty without false positives (no criminal reputation assumed)."
      : recipientNovel
        ? "Recipient has not appeared in verifiable prior vault spend history; independent verification recommended (no criminal reputation implied)."
        : "Recipient matches a previously observed treasury counterparty.",
  });

  // 4. TRANSACTION_FREQUENCY
  const freqCount = input.operation === "spend" ? recentSpends.length + 1 : recentSpends.length;
  let freqWeight = 0;
  let freqSev: RiskSeverity = "LOW";
  if (input.operation === "spend") {
    if (freqCount >= 5) {
      freqWeight = 22;
      freqSev = "HIGH";
    } else if (freqCount >= 3) {
      freqWeight = 12;
      freqSev = "MEDIUM";
    }
  }
  factors.push({
    code: "TRANSACTION_FREQUENCY",
    title: "Transaction Frequency (60m Window)",
    weight: freqWeight,
    observedValue: `${freqCount} spend(s) in 60m window`,
    baselineThreshold: "MEDIUM >= 3 spends/hr, HIGH >= 5 spends/hr",
    severity: freqSev,
    dataSource: recentSpends.length > 0 ? recentSpends[0].provenance : input.primarySource,
    confidence: recentSpends.length > 0 ? "HIGH" : "MEDIUM",
    triggered: freqWeight > 0,
    correlatedGroup: "BEHAVIORAL_VELOCITY",
    explanation:
      freqWeight > 0
        ? "Elevated spend frequency within a 60-minute window compared against routine treasury cadence."
        : "Transaction frequency within the trailing 60-minute window is normal.",
  });

  // 5. SPENDING_VELOCITY
  const recentSpentLovelace = recentSpends.reduce((acc, h) => acc + BigInt(h.amountLovelace), 0n);
  const projectedWindowSpend =
    input.operation === "spend"
      ? recentSpentLovelace + input.requestedAmountLovelace
      : recentSpentLovelace;
  const velocityBps = bps(projectedWindowSpend, effectiveInitialMaob);
  let velWeight = 0;
  let velSev: RiskSeverity = "LOW";
  if (input.operation === "spend" && recentSpends.length >= 1) {
    if (velocityBps >= 8_500n) {
      velWeight = 26;
      velSev = "HIGH";
    } else if (velocityBps >= 6_000n) {
      velWeight = 16;
      velSev = "MEDIUM";
    }
  }
  factors.push({
    code: "SPENDING_VELOCITY",
    title: "Cumulative Spending Velocity (60m vs Epoch MAOB)",
    weight: velWeight,
    observedValue: `${formatBpsPct(velocityBps)} (${formatAdaInt(projectedWindowSpend)} / ${formatAdaInt(effectiveInitialMaob)})`,
    baselineThreshold: "MEDIUM >= 60%, HIGH >= 85% of epoch MAOB within 60m",
    severity: velSev,
    dataSource: recentSpends.length > 0 ? recentSpends[0].provenance : input.primarySource,
    confidence: recentSpends.length > 0 ? "HIGH" : "LOW",
    triggered: velWeight > 0,
    correlatedGroup: "BEHAVIORAL_VELOCITY",
    explanation:
      velWeight > 0
        ? "Cumulative debits over the last 60 minutes are consuming most of the epoch MAOB at high speed."
        : "Cumulative 60-minute spending velocity is within normal epoch pacing.",
  });

  // 6. REPEATED_SMALL_WITHDRAWALS (structuring / smurfing)
  const smallThresholdLovelace = (effectiveInitialMaob * 35n) / 100n;
  const recentSmallSpends = recentSpends.filter(
    (h) => BigInt(h.amountLovelace) > 0n && BigInt(h.amountLovelace) <= smallThresholdLovelace,
  );
  const currentIsSmall =
    input.operation === "spend" &&
    input.requestedAmountLovelace > 0n &&
    input.requestedAmountLovelace <= smallThresholdLovelace;
  const smallCount = recentSmallSpends.length + (currentIsSmall ? 1 : 0);
  const smallSum =
    recentSmallSpends.reduce((a, h) => a + BigInt(h.amountLovelace), 0n) +
    (currentIsSmall ? input.requestedAmountLovelace : 0n);
  const smallSumBps = bps(smallSum, effectiveInitialMaob);
  const smurfingTriggered =
    input.operation === "spend" && smallCount >= 3 && smallSumBps >= 5_000n;
  factors.push({
    code: "REPEATED_SMALL_WITHDRAWALS",
    title: "Repeated Small Withdrawals (Structuring Pattern)",
    weight: smurfingTriggered ? 28 : 0,
    observedValue: `${smallCount} small debit(s) totaling ${formatBpsPct(smallSumBps)} of epoch MAOB`,
    baselineThreshold: ">= 3 debits <= 35% MAOB each, summing >= 50% of epoch MAOB in 60m",
    severity: smurfingTriggered ? "HIGH" : "LOW",
    dataSource: recentSpends.length > 0 ? recentSpends[0].provenance : input.primarySource,
    confidence: recentSpends.length >= 2 ? "HIGH" : "LOW",
    triggered: smurfingTriggered,
    correlatedGroup: "BEHAVIORAL_VELOCITY",
    explanation: smurfingTriggered
      ? "Multiple individually valid smaller withdrawals in a short window resemble fragmented budget draining by a compromised operator."
      : "No fragmented small-withdrawal structuring pattern detected.",
  });

  // 7. NEAR_BUDGET_EXHAUSTION
  const remainingAfter =
    input.operation === "spend" && input.remainingMaobLovelace >= input.requestedAmountLovelace
      ? input.remainingMaobLovelace - input.requestedAmountLovelace
      : input.remainingMaobLovelace;
  const remainingAfterBps = bps(remainingAfter, effectiveInitialMaob);
  const nearExhaustion =
    input.operation === "spend" &&
    !maobExceeded &&
    (remainingAfter === 0n || remainingAfterBps <= 1_000n);
  factors.push({
    code: "NEAR_BUDGET_EXHAUSTION",
    title: "Near-Budget Exhaustion Behavior",
    weight: nearExhaustion ? 20 : 0,
    observedValue:
      input.operation === "spend"
        ? `Projected remaining MAOB: ${formatAdaInt(remainingAfter)} (${formatBpsPct(remainingAfterBps)} of initial)`
        : "N/A",
    baselineThreshold: "Remaining MAOB <= 10% of initial epoch budget or 0 tADA",
    severity: nearExhaustion ? "HIGH" : "LOW",
    dataSource: input.primarySource,
    confidence: "HIGH",
    triggered: nearExhaustion,
    correlatedGroup: "BUDGET_PRESSURE",
    explanation: nearExhaustion
      ? "This debit leaves <= 10% (or 0 tADA) of the epoch MAOB, exhausting ordinary operational headroom until independent Renewal Authority acts."
      : "Sufficient MAOB headroom remains after this operation.",
  });

  // 8. UNEXPECTED_AMOUNT_DEVIATION
  let avgPrevLovelace = 0n;
  let deviationPct = 0n;
  let devWeight = 0;
  let devSev: RiskSeverity = "LOW";
  if (input.operation === "spend" && historySufficient) {
    const sumHist = spendHistory.reduce((acc, h) => acc + BigInt(h.amountLovelace), 0n);
    avgPrevLovelace = sumHist / BigInt(spendHistory.length);
    if (avgPrevLovelace > 0n) {
      deviationPct = (input.requestedAmountLovelace * 100n) / avgPrevLovelace;
      if (deviationPct >= 300n) {
        devWeight = 18;
        devSev = "HIGH";
      } else if (deviationPct >= 200n) {
        devWeight = 10;
        devSev = "MEDIUM";
      }
    }
  }
  factors.push({
    code: "UNEXPECTED_AMOUNT_DEVIATION",
    title: "Unexpected Amount Deviation vs Historical Mean",
    weight: devWeight,
    observedValue: !historySufficient
      ? `Unassessed (${historyCount}/${MIN_HISTORY_FOR_BASELINE} historical spends)`
      : input.operation === "spend"
        ? `${deviationPct.toString()}% of historical mean (${formatAdaInt(avgPrevLovelace)})`
        : "N/A",
    baselineThreshold: "MEDIUM >= 200%, HIGH >= 300% of historical mean (requires >= 3 spends)",
    severity: devSev,
    dataSource: historySource,
    confidence: historySufficient ? "HIGH" : "LOW",
    triggered: devWeight > 0,
    correlatedGroup: "HISTORICAL_ANOMALY",
    explanation: !historySufficient
      ? "Baseline mean unavailable due to insufficient verifiable spend history."
      : devWeight > 0
        ? "Requested spend substantially exceeds the historical average debit for this vault."
        : "Requested amount aligns with the observed historical spending baseline.",
  });

  // 9. REPEATED_REJECTED_ATTEMPTS
  const rejCount = recentRejects.length;
  let rejWeight = 0;
  let rejSev: RiskSeverity = "LOW";
  if (rejCount >= 4) {
    rejWeight = 20;
    rejSev = "HIGH";
  } else if (rejCount >= 2) {
    rejWeight = 12;
    rejSev = "MEDIUM";
  }
  factors.push({
    code: "REPEATED_REJECTED_ATTEMPTS",
    title: "Repeated Rejected Attempts (Probing Telemetry)",
    weight: rejWeight,
    observedValue: `${rejCount} rejected preflight/tx attempt(s) in trailing 30m`,
    baselineThreshold: "MEDIUM >= 2, HIGH >= 4 rejected attempts in 30m",
    severity: rejSev,
    dataSource: rejCount > 0 ? recentRejects[0].provenance : input.primarySource,
    confidence: "HIGH",
    triggered: rejWeight > 0,
    correlatedGroup: "ADVERSARIAL_BEHAVIOR",
    explanation:
      rejWeight > 0
        ? "Multiple recent rejected attempts observed in local BFF telemetry, indicative of boundary probing or misconfigured automation."
        : "No repeated rejected attempts detected in trailing 30-minute telemetry.",
  });

  // 10. AUTHORITY_MISMATCH
  const authMismatch =
    input.connectedAuthority !== "READ_ONLY" &&
    input.connectedAuthority !== input.requiredAuthority &&
    !(input.operation === "deposit" && input.connectedAuthority !== "UNPRIVILEGED");
  const readOnlyBlocked = input.connectedAuthority === "READ_ONLY";
  const authTriggered = authMismatch || readOnlyBlocked;
  factors.push({
    code: "AUTHORITY_MISMATCH",
    title: "Authority Role Mismatch",
    weight: authMismatch ? 40 : readOnlyBlocked ? 20 : 0,
    observedValue: `Connected: ${input.connectedAuthority} | Required: ${input.requiredAuthority}`,
    baselineThreshold: "Connected key hash must match immutable required role",
    severity: authMismatch ? "CRITICAL" : readOnlyBlocked ? "MEDIUM" : "LOW",
    dataSource: input.primarySource,
    confidence: "HIGH",
    triggered: authTriggered,
    correlatedGroup: "PROTOCOL_GATE",
    explanation: authMismatch
      ? "Connected authority does not match the required immutable key hash; Plutus V3 validator rejects unauthorized signers (INV05/INV08/INV09)."
      : readOnlyBlocked
        ? "No signing wallet connected (read-only mode); advisory assessment only."
        : "Connected credential matches the authority required for this operation.",
  });

  // 11. PROTOCOL_PAUSED
  const pausedBlocksOp = input.settingsPaused === true && input.operation === "spend";
  factors.push({
    code: "PROTOCOL_PAUSED",
    title: "ContractsLibrary Protocol Pause State",
    weight: pausedBlocksOp ? 45 : 0,
    observedValue:
      input.settingsPaused === null
        ? "UNKNOWN"
        : input.settingsPaused
          ? "PAUSED (pause_protocol=true)"
          : "OPERATIONAL (pause_protocol=false)",
    baselineThreshold: "Ordinary Spend requires pause_protocol=false; Recover remains independent",
    severity: pausedBlocksOp ? "CRITICAL" : "LOW",
    dataSource: input.primarySource,
    confidence: input.settingsPaused === null ? "LOW" : "HIGH",
    triggered: pausedBlocksOp,
    correlatedGroup: "PROTOCOL_GATE",
    explanation: pausedBlocksOp
      ? "ContractsLibrary Settings UTxO has pause_protocol=true; ordinary Spend is rejected on-chain while independent Recovery remains available."
      : input.settingsPaused === true && input.operation === "recover"
        ? "Protocol is paused, and terminal Recovery intentionally remains operational independently of Settings."
        : "Protocol Settings UTxO is operational.",
  });

  // 12. STALE_UTXO
  factors.push({
    code: "STALE_UTXO",
    title: "Stale UTxO or Aged Blockchain State",
    weight: stale ? 30 : 0,
    observedValue: input.staleUtxoDetected
      ? "Spent/stale wallet UTxO detected (RUN006-OBS-LACE-001 pattern)"
      : `State age: ${Math.round(dataAgeMs / 1000)}s`,
    baselineThreshold: "Zero stale UTxOs and snapshot age <= 120s",
    severity: stale ? "HIGH" : "LOW",
    dataSource: input.primarySource,
    confidence: "HIGH",
    triggered: stale,
    correlatedGroup: "DATA_INTEGRITY",
    explanation: stale
      ? "Blockchain state or wallet UTxO set is stale; re-sync before signing to avoid Phase-1 UTxO failure."
      : "Live vault snapshot and wallet UTxO set are fresh.",
  });

  // 13. NETWORK_MISMATCH
  factors.push({
    code: "NETWORK_MISMATCH",
    title: "Authorized Network Gate Integrity",
    weight: input.networkMismatchDetected ? 35 : 0,
    observedValue: input.networkMismatchDetected
      ? "MISMATCH (Mainnet or Preview/Preprod discrepancy)"
      : `Verified ${input.network}`,
    baselineThreshold: "Strict Preprod (magic 1) or Local Yaci Devnet; Mainnet/Preview blocked",
    severity: input.networkMismatchDetected ? "CRITICAL" : "LOW",
    dataSource: input.primarySource,
    confidence: "HIGH",
    triggered: input.networkMismatchDetected,
    correlatedGroup: "DATA_INTEGRITY",
    explanation: input.networkMismatchDetected
      ? "Wallet or payload failed network gate verification; transaction must be aborted."
      : "Target network matches authorized testnet configuration.",
  });

  // 14. PROVIDER_INCONSISTENCY
  factors.push({
    code: "PROVIDER_INCONSISTENCY",
    title: "Blockchain Provider & Manifest Consistency",
    weight: input.providerInconsistent ? 25 : 0,
    observedValue: input.providerInconsistent ? "Inconsistent / unverified state" : "Consistent",
    baselineThreshold: "Provider snapshot and cryptographic manifest derivation must match",
    severity: input.providerInconsistent ? "HIGH" : "LOW",
    dataSource: input.primarySource,
    confidence: "HIGH",
    triggered: input.providerInconsistent,
    correlatedGroup: "DATA_INTEGRITY",
    explanation: input.providerInconsistent
      ? "Provider data or cryptographic manifest derivation showed inconsistency; verify before signing."
      : "Provider snapshot aligns with derived script hash and policy ID.",
  });

  // 15. ANOMALOUS_VALID_SEQUENCE (multi-signal compromised operator pattern within MAOB)
  const behavioralTriggers = [
    recipientNovel,
    freqWeight > 0,
    velWeight > 0,
    smurfingTriggered,
    nearExhaustion,
    devWeight > 0,
    rejWeight > 0,
  ].filter(Boolean).length;
  const anomalousValidSeq =
    input.operation === "spend" && !maobExceeded && behavioralTriggers >= 2;
  factors.push({
    code: "ANOMALOUS_VALID_SEQUENCE",
    title: "Anomalous Sequence of Individually Valid Transactions",
    weight: anomalousValidSeq ? 32 : 0,
    observedValue: anomalousValidSeq
      ? `${behavioralTriggers} concurrent behavioral risk indicators on a contract-valid debit`
      : `${behavioralTriggers} behavioral indicator(s)`,
    baselineThreshold: ">= 2 concurrent behavioral anomalies on an individually valid spend",
    severity: anomalousValidSeq ? "HIGH" : "LOW",
    dataSource: historySufficient ? historySource : input.primarySource,
    confidence: historySufficient || recentSpends.length >= 2 ? "HIGH" : "MEDIUM",
    triggered: anomalousValidSeq,
    correlatedGroup: "BEHAVIORAL_VELOCITY",
    explanation: anomalousValidSeq
      ? "Although individually within remaining MAOB, the combined behavioral sequence indicates potential operator compromise or runaway automation."
      : "No multi-signal anomalous sequence detected.",
  });

  // 16. INSUFFICIENT_HISTORY
  factors.push({
    code: "INSUFFICIENT_HISTORY",
    title: "Insufficient Historical Behavioral Evidence",
    weight: 0, // Does not artificially inflate fraud score; explicitly communicates lower confidence
    observedValue: `${historyCount} verifiable spend event(s)`,
    baselineThreshold: `>= ${MIN_HISTORY_FOR_BASELINE} confirmed spends required for behavioral baseline`,
    severity: "LOW",
    dataSource: historySufficient ? historySource : "INSUFFICIENT_HISTORY",
    confidence: historySufficient ? "HIGH" : "LOW",
    triggered: !historySufficient,
    correlatedGroup: "EVIDENCE_QUALITY",
    explanation: !historySufficient
      ? "INSUFFICIENT_HISTORY: Fewer than 3 verifiable spends exist for this vault. Behavioral novelty and amount-deviation baselines are explicitly withheld rather than fabricated."
      : `Behavioral baseline supported by ${historyCount} verifiable historical spend event(s).`,
  });

  // Anti-double-counting aggregation across correlated groups:
  // Within each group, take MAX signal weight + 25% of secondary triggered signals, capped at group cap.
  const groupBuckets = new Map<string, number[]>();
  for (const f of factors) {
    if (f.weight <= 0) continue;
    const grp = f.correlatedGroup ?? "OTHER";
    const arr = groupBuckets.get(grp) ?? [];
    arr.push(f.weight);
    groupBuckets.set(grp, arr);
  }

  const groupContributions: Record<string, number> = {};
  let totalScore = 0;
  for (const [grp, weights] of groupBuckets.entries()) {
    const sorted = [...weights].sort((a, b) => b - a);
    const primary = sorted[0] ?? 0;
    const secondary = sorted.slice(1).reduce((acc, w) => acc + Math.floor(w / 4), 0);
    const capped = Math.min(pickGroupCap(grp), primary + secondary);
    groupContributions[grp] = capped;
    totalScore += capped;
  }

  // Escalate to CRITICAL if on-chain policy hard-blocks (MAOB exceeded, paused, mismatch)
  if (maobExceeded || pausedBlocksOp || input.networkMismatchDetected) {
    totalScore = Math.max(totalScore, 85);
  }
  // Escalate to HIGH/CRITICAL when compromised-operator sequence combines multiple groups
  if (anomalousValidSeq && (smurfingTriggered || (recipientNovel && nearExhaustion))) {
    totalScore = Math.max(totalScore, 72);
  }

  const score = Math.min(100, Math.max(0, totalScore));
  const severity = scoreToSeverity(score);

  let recommendation: RiskRecommendation = "ALLOW_UNDER_ONCHAIN_MAOB";
  if (anomalousValidSeq && (smurfingTriggered || nearExhaustion || rejCount >= 2)) {
    recommendation = "RECOMMEND_SETTINGS_PAUSE";
  } else if (severity === "CRITICAL" || severity === "HIGH") {
    recommendation = "RECOMMEND_HOLD_AND_VERIFY";
  } else if (severity === "MEDIUM") {
    recommendation = "REQUIRE_HUMAN_REVIEW";
  }

  const triggeredFactors = factors.filter((f) => f.triggered);
  const triggeredCodes = triggeredFactors.map((f) => f.code as RiskSignalCode);

  const explanationParts: string[] = [];
  if (triggeredFactors.filter((f) => f.weight > 0).length === 0) {
    explanationParts.push(
      `Deterministic Layer A score is ${score}/100 (${severity}): no high-risk financial or behavioral thresholds were breached.`,
    );
  } else {
    const top = triggeredFactors
      .filter((f) => f.weight > 0)
      .sort((a, b) => b.weight - a.weight)
      .slice(0, 3)
      .map((f) => `${f.code} (${f.observedValue})`);
    explanationParts.push(
      `Deterministic Layer A score is ${score}/100 (${severity}), driven by: ${top.join("; ")}.`,
    );
  }
  if (!historySufficient) {
    explanationParts.push(
      "Behavioral baseline marked INSUFFICIENT_HISTORY (< 3 verifiable prior spends).",
    );
  }
  explanationParts.push(
    "Advisory only: Cardano Plutus V3 validators enforce MAOB and role boundaries independently.",
  );

  const recommendedHumanActions: string[] = [];
  if (maobExceeded) {
    recommendedHumanActions.push(
      "Do not sign: requested amount exceeds remaining epoch MAOB and will be rejected on-chain.",
    );
  }
  if (pausedBlocksOp) {
    recommendedHumanActions.push(
      "Protocol is paused: coordinate with independent Settings Authority to evaluate unpause or Recovery Authority if incident recovery is needed.",
    );
  }
  if (recommendation === "RECOMMEND_SETTINGS_PAUSE") {
    recommendedHumanActions.push(
      "Alert independent Settings Authority to review whether Propose+Apply Pause is warranted.",
    );
    recommendedHumanActions.push(
      "Verify out-of-band with treasury operator whether credentials or automation were compromised.",
    );
  } else if (recommendation === "RECOMMEND_HOLD_AND_VERIFY") {
    recommendedHumanActions.push(
      "Hold CIP-30 signature and verify recipient address and spending purpose out-of-band.",
    );
  } else if (recommendation === "REQUIRE_HUMAN_REVIEW") {
    recommendedHumanActions.push(
      "Review financial impact (capital & MAOB delta) carefully before explicit CIP-30 consent.",
    );
  } else {
    recommendedHumanActions.push(
      "Verify transaction hash and recipient in Pre-Signature Review before consenting in CIP-30 wallet.",
    );
  }

  const inputFingerprint = computeAssessmentFingerprint({
    vaultPolicyId: input.vaultPolicyId,
    authorizationEpoch: input.authorizationEpoch,
    operation: input.operation,
    requestedAmountLovelace: input.requestedAmountLovelace.toString(),
    remainingMaobLovelace: input.remainingMaobLovelace.toString(),
    vaultCapitalLovelace: input.vaultCapitalLovelace.toString(),
    recipientAddress: input.recipientAddress,
    initiatorKeyHash: input.initiatorKeyHash,
    vaultUtxoRef: input.vaultUtxoRef,
    txBodyHash: input.txBodyHash,
    settingsPaused: input.settingsPaused,
  });

  return {
    score,
    severity,
    recommendation,
    factors,
    triggeredCodes,
    explanation: explanationParts.join(" "),
    recommendedHumanActions,
    inputFingerprint,
    dataAgeMs,
    stale,
    historyCount,
    historySufficient,
    rejectedAttemptsCount: rejCount,
    groupContributions,
  };
}
