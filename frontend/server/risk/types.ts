import type {
  AuthorityRole,
  DataProvenance,
  EvidenceProvenanceBreakdown,
  HistoricalEventStatus,
  ReviewState,
  RiskFactor,
  RiskRecommendation,
  RiskSeverity,
  RiskSignalCode,
} from "../../src/domain/types.js";

export interface HistoricalVaultEvent {
  id: string;
  vaultPolicyId: string;
  operation: "spend" | "deposit" | "renew_budget" | "recover" | "initialize";
  amountLovelace: string;
  recipientAddress?: string | null;
  initiatorKeyHash?: string | null;
  authorizationEpoch: string;
  timestampMs: number;
  txHash?: string | null;
  provenance: DataProvenance;
  status?: HistoricalEventStatus;
  confirmedAtMs?: number | null;
  blockHash?: string | null;
  slot?: number | null;
}

export interface RejectedAttemptEvent {
  vaultPolicyId: string;
  operation: string;
  reason: string;
  reviewState: string;
  timestampMs: number;
  provenance: DataProvenance;
}

export interface DeterministicRiskInput {
  requestId: string;
  vaultPolicyId: string;
  authorizationEpoch: string;
  operation: "spend" | "deposit" | "renew_budget" | "recover";
  requestedAmountLovelace: bigint;
  remainingMaobLovelace: bigint;
  initialMaobLovelace: bigint;
  vaultCapitalLovelace: bigint;
  recipientAddress?: string | null;
  initiatorKeyHash: string;
  connectedAuthority: AuthorityRole;
  requiredAuthority: AuthorityRole;
  settingsPaused: boolean | null;
  vaultUtxoRef: string | null;
  txBodyHash: string | null;
  preflightId: string | null;
  reviewState: ReviewState;
  evaluationKind: "PLUTUS_V3_REAL" | "OFFCHAIN_PREFLIGHT";
  evaluationPassed: boolean;
  evaluationMessage: string;
  requestedAtMs: number;
  dataFetchedAtMs: number;
  network: "preprod" | "devnet";
  primarySource: DataProvenance;
  staleUtxoDetected: boolean;
  networkMismatchDetected: boolean;
  providerInconsistent: boolean;
  history: HistoricalVaultEvent[];
  rejectedAttempts: RejectedAttemptEvent[];
  syntheticScenarioId?: string | null;
  untrustedMemo?: string | null;
  verifiedServerSide?: boolean;
  clientDeclaredDiscrepancies?: string[];
  provenanceBreakdown?: EvidenceProvenanceBreakdown;
}

export interface DeterministicRiskOutput {
  score: number;
  severity: RiskSeverity;
  recommendation: RiskRecommendation;
  factors: RiskFactor[];
  triggeredCodes: RiskSignalCode[];
  explanation: string;
  recommendedHumanActions: string[];
  inputFingerprint: string;
  dataAgeMs: number;
  stale: boolean;
  historyCount: number;
  historySufficient: boolean;
  rejectedAttemptsCount: number;
  groupContributions: Record<string, number>;
}

export type SupportedAiProviderKind =
  | "llama_cpp"
  | "ollama"
  | "gemini"
  | "openai_compatible"
  | "none";

export interface AiProviderRuntimeConfig {
  provider: SupportedAiProviderKind;
  model: string;
  baseUrl: string;
  apiKey: string;
  timeoutMs: number;
}
