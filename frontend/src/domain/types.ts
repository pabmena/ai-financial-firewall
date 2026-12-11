export type NavSection =
  | "overview"
  | "operations"
  | "policies"
  | "sentinel"
  | "audit"
  | "about";

export type AuthorityRole =
  | "OPERATOR"
  | "RENEWAL_AUTHORITY"
  | "RECOVERY_AUTHORITY"
  | "SETTINGS_AUTHORITY"
  | "UNPRIVILEGED"
  | "READ_ONLY";

export type ReviewState =
  | "READY_FOR_SIGNATURE"
  | "ADVISORY_ONLY"
  | "BLOCKED_BY_POLICY"
  | "INVALID_AUTHORITY"
  | "INSUFFICIENT_BUDGET"
  | "PROTOCOL_PAUSED"
  | "STALE_STATE"
  | "EVALUATION_FAILED"
  | "PROVIDER_UNAVAILABLE";

export type TxLifecycleStage =
  | "Draft"
  | "Preflight"
  | "Awaiting Signature"
  | "Signing Rejected"
  | "Signing Failed"
  | "Signed"
  | "Submitted"
  | "Submission Rejected"
  | "Submission Unknown"
  | "Confirmed"
  | "Rejected"
  | "Expired"
  | "Confirmation Unknown";

export interface VaultRolesPublic {
  operatorKeyHash: string;
  renewalAuthorityKeyHash: string;
  recoveryAuthorityKeyHash: string;
  recoveryDestinationAddress: string;
}

export interface PublicSettingsManifest {
  schemaVersion: "1.0.0";
  network: "preprod";
  networkMagic: 1;
  deployedAtUtc?: string;
  policyId: string;
  tokenNameHex: string;
  scriptAddress: string;
  seedUtxo: { txHash: string; outputIndex: number };
  authKeyHash: string;
  applyDelayMs: number;
  launchTxHash: string;
  status: "ACTIVE";
  representativeTxs: Record<string, string>;
}

export interface PublicVaultManifest {
  schemaVersion: "1.0.0";
  instanceRole: "certification_vault" | "demo_vault";
  network: "preprod";
  networkMagic: 1;
  deployedAtUtc?: string;
  sourceCommit: string;
  blueprintSha256: string;
  unparameterizedScriptHash: string;
  policyId: string;
  scriptHash: string;
  vaultAddress: string;
  stateTokenNameHex: string;
  stateAssetUnit: string;
  seedUtxo: { txHash: string; outputIndex: number };
  roles: VaultRolesPublic;
  settings: {
    policyId: string;
    tokenNameHex: string;
    scriptAddress: string;
  };
  initialCapitalLovelace: string;
  initialBudgetLovelace: string;
  initializationTxHash: string;
  status: "ACTIVE" | "CLOSED";
  representativeTxs: Record<string, string>;
}

export interface CustomVaultEntry {
  id: string;
  label: string;
  ownershipModel: "PUBLIC_DEMO" | "OWN_SETTINGS" | "SHARED_SETTINGS";
  vaultManifest: PublicVaultManifest;
  settingsManifest: PublicSettingsManifest;
  addedAtUtc: string;
}

export interface LiveVaultData {
  ok: boolean;
  stale: boolean;
  fetchedAtUtc: string;
  network: "preprod" | "devnet";
  networkMagic: number;
  source: string;
  isPublicDemoInstance?: boolean;
  isPublicSettingsInstance?: boolean;
  demoVault: {
    active: boolean;
    status: "ACTIVE" | "CLOSED";
    policyId: string;
    scriptHash: string;
    vaultAddress: string;
    stateAssetUnit: string;
    utxoRef: string | null;
    capitalLovelace: string;
    initialBudgetLovelace: string;
    remainingBudgetLovelace: string;
    authorizationEpoch: string;
    stateVersion: string;
    ordinaryExposureLovelace: string;
    capitalOutsideBudgetLovelace: string;
    roles: VaultRolesPublic;
    manifestVerification: {
      ok: boolean;
      checks: {
        networkGateOk: boolean;
        derivedPolicyMatches: boolean;
        derivedAddressMatches: boolean;
        derivedAssetUnitMatches: boolean;
        onChainStateMatchesStatus: boolean;
      };
      errors: string[];
    };
  };
  settings: {
    policyId: string;
    tokenNameHex: string;
    scriptAddress: string;
    authKeyHash: string;
    applyDelayMs: number;
    utxoRef: string | null;
    paused: boolean | null;
    pending?: { paused: boolean; applyAfter: number } | null;
    status: "OPERATIONAL" | "PAUSED" | "UNKNOWN";
    manifestVerification: { ok: boolean; errors: string[] };
  };
  certificationVault?: {
    status: "CLOSED" | "ACTIVE";
    policyId: string;
    vaultAddress: string;
    manifestVerification: { ok: boolean; errors: string[] };
  };
}

export interface NetworkStatusData {
  ok: boolean;
  network: "preprod" | "devnet";
  networkMagic: number;
  networkId: number;
  providerKind: "koios" | "blockfrost" | "yaci";
  source: string;
  verifiedAtUtc: string;
  tip: {
    hash: string;
    epoch: number;
    height: number;
    slot: number;
    timeSec: number;
    era?: string;
  };
}

export interface ManifestsAuditPayload {
  ok: boolean;
  source: string;
  settings: PublicSettingsManifest;
  certificationVault: PublicVaultManifest;
  demoVault: PublicVaultManifest;
  certificationJourney: Array<{
    step: number;
    operation: string;
    epoch: number;
    deltaAda: string;
    capitalAfterAda: string;
    maobAfterAda: string;
    status: "CONFIRMED" | "REJECTED_PHASE2_NOT_SUBMITTED";
    txHash: string | null;
  }>;
  reconciliationEquation: {
    initialCapitalAda: number;
    depositAda: number;
    epoch1SpentAda: number;
    epoch2SpentAda: number;
    terminalRecoveredAda: number;
    remainingVaultAda: number;
    discrepancyLovelace: string;
    formula: string;
  };
  historicalRuns: {
    run005: Record<string, string | number>;
    run006: Record<string, string | number>;
  };
}

export interface CollateralCheckResult {
  ok: boolean;
  checkedAtUtc: string;
  network: "preprod" | "devnet";
  address: string;
  totalBalanceLovelace: string;
  utxoRefs: string[];
  collateral: {
    ok: boolean;
    reason: string | null;
    selectedCollateralRef: string | null;
    selectedCollateralLovelace: string;
    operationalBalanceLovelace: string;
    pureAdaUtxoCount: number;
    totalUtxoCount: number;
    hasDedicatedRecommendedCollateral: boolean;
  };
}

export interface WalletReconcileResult {
  ok: boolean;
  reconciled: boolean;
  checkedAtUtc: string;
  network: "preprod" | "devnet";
  addressesChecked: string[];
  walletReportedRefs: string[];
  providerLiveRefs: string[];
  validRefs: string[];
  staleRefs: string[];
  mixedValidAndStale: boolean;
  previewPreprodMismatch: boolean;
  totalProviderBalanceLovelace: string;
  totalWalletReportedBalanceLovelace: string;
  reason: string | null;
  collateral: CollateralCheckResult["collateral"];
}

export interface WalletSession {
  connected: boolean;
  walletKey: string | null;
  walletName: string;
  networkId: number | null;
  mainnetBlocked: boolean;
  networkMismatchReason: string | null;
  address: string | null;
  addresses: string[];
  paymentKeyHash: string | null;
  utxoCount: number;
  utxoRefs: string[];
  walletReportedUtxoCborHexes: string[];
  staleUtxoRefs: string[];
  collateralCount: number;
  collateralCheck: CollateralCheckResult | null;
  reconciliation: WalletReconcileResult | null;
  authorityRole: AuthorityRole;
  isTestDouble?: boolean;
}

export interface TransactionReviewPayload {
  preflightId?: string;
  operation:
    | "spend"
    | "deposit"
    | "renew_budget"
    | "recover"
    | "create_vault"
    | "settings_launch"
    | "settings_pause"
    | "settings_unpause"
    | "settings_apply";
  operationLabel: string;
  reviewState: ReviewState;
  requiredAuthority: AuthorityRole;
  connectedAuthority: AuthorityRole;
  amountLovelace: string;
  recipientAddress?: string;
  vaultAddress: string;
  vaultUtxoRef?: string | null;
  capitalBeforeLovelace: string;
  capitalProjectedLovelace: string;
  maobBeforeLovelace: string;
  maobProjectedLovelace: string;
  epochBefore: string;
  epochProjected: string;
  estimatedFeeLovelace: string;
  requiredSigners?: string[];
  collateralRef?: string | null;
  protocolStatus: "OPERATIONAL" | "PAUSED" | "UNKNOWN";
  evaluation: {
    kind: "PLUTUS_V3_REAL" | "OFFCHAIN_PREFLIGHT";
    passed: boolean;
    category?: string;
    message: string;
  };
  warnings: string[];
  rejectionReason?: string;
  txHash?: string;
  unsignedTxCbor?: string;
  pendingVaultManifest?: PublicVaultManifest;
  pendingSettingsManifest?: PublicSettingsManifest;
  applyAfter?: number;
  isPublicDemoProtected?: boolean;
  riskAssessment?: RiskAssessmentResult;
}

export interface LifecycleRecord {
  id: string;
  operationLabel: string;
  stage: TxLifecycleStage;
  txHash?: string;
  vaultUtxoRef?: string | null;
  explorerUrl?: string | null;
  detail: string;
  updatedAtUtc: string;
  history: Array<{ stage: TxLifecycleStage; atUtc: string; detail: string }>;
}

// RUN007-F12 & RUN008 — AI Risk Sentinel Typed Contracts (Backward Compatible)
export type RiskSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type RiskRecommendation =
  | "ALLOW_UNDER_ONCHAIN_MAOB"
  | "REQUIRE_HUMAN_REVIEW"
  | "RECOMMEND_HOLD_AND_VERIFY"
  | "RECOMMEND_SETTINGS_PAUSE";

export type DataProvenance =
  | "ON_CHAIN_CONFIRMED"
  | "DEVNET_CONFIRMED"
  | "DEVNET_LIVE"
  | "VERIFIED_PREFLIGHT"
  | "CLIENT_DECLARED"
  | "HISTORICAL_EVIDENCE"
  | "SYNTHETIC_SCENARIO"
  | "INSUFFICIENT_HISTORY"
  | "INSUFFICIENT_DATA"
  | "UNVERIFIED"
  | "UNVERIFIABLE";

export type AiProviderStatus =
  | "AI_AVAILABLE"
  | "AI_PENDING"
  | "AI_NOT_CONFIGURED"
  | "AI_TIMEOUT"
  | "AI_UNAVAILABLE"
  | "INVALID_AI_RESPONSE"
  | "AI_UNTRUSTED_OUTPUT"
  | "INSUFFICIENT_DATA"
  | "STALE_ASSESSMENT"
  | "DETERMINISTIC_ONLY";

export type HistoricalEventStatus =
  | "SUBMITTED"
  | "PENDING"
  | "CONFIRMED"
  | "REJECTED"
  | "UNKNOWN";

export type RiskSignalCode =
  | "MAOB_UTILIZATION_RATIO"
  | "TREASURY_EXPOSURE_RATIO"
  | "RECIPIENT_NOVELTY"
  | "TRANSACTION_FREQUENCY"
  | "SPENDING_VELOCITY"
  | "REPEATED_SMALL_WITHDRAWALS"
  | "NEAR_BUDGET_EXHAUSTION"
  | "UNEXPECTED_AMOUNT_DEVIATION"
  | "REPEATED_REJECTED_ATTEMPTS"
  | "AUTHORITY_MISMATCH"
  | "PROTOCOL_PAUSED"
  | "STALE_UTXO"
  | "NETWORK_MISMATCH"
  | "PROVIDER_INCONSISTENCY"
  | "ANOMALOUS_VALID_SEQUENCE"
  | "INSUFFICIENT_HISTORY";

export interface RiskFactor {
  code: string;
  title: string;
  weight: number;
  observedValue: string;
  baselineThreshold: string;
  explanation: string;
  severity?: RiskSeverity;
  dataSource?: DataProvenance;
  confidence?: "HIGH" | "MEDIUM" | "LOW";
  triggered?: boolean;
  correlatedGroup?: string;
}

export interface RiskAssessmentRequest {
  requestId: string;
  vaultPolicyId: string;
  authorizationEpoch: string;
  operation: "spend" | "deposit" | "renew_budget" | "recover";
  requestedAmountLovelace: string;
  remainingMaobLovelace: string;
  vaultCapitalLovelace: string;
  recipientAddress?: string;
  initiatorKeyHash: string;
  requestedAtUtc: string;
  initialMaobLovelace?: string;
  connectedAuthority?: AuthorityRole;
  requiredAuthority?: AuthorityRole;
  settingsPaused?: boolean | null;
  vaultUtxoRef?: string | null;
  txBodyHash?: string | null;
  preflightId?: string | null;
  reviewState?: ReviewState;
  dataFetchedAtUtc?: string;
  network?: "preprod" | "devnet";
  staleUtxoDetected?: boolean;
  networkMismatchDetected?: boolean;
  providerInconsistent?: boolean;
  untrustedMemo?: string;
}

export interface SentinelModelMetadata {
  modelId: string;
  modelVersion: string;
  provider?: string;
  mode: "ADVISORY_READ_ONLY";
  hasFinancialAuthority: false;
  canSignTransactions: false;
  canModifyMaob: false;
  canBypassValidators: false;
}

export interface AiContextualAssessment {
  status: AiProviderStatus;
  aiSeverity: RiskSeverity | null;
  contextualExplanation: string | null;
  detectedPatterns: string[];
  evidenceReferences: string[];
  uncertainties: string[];
  aiRecommendation: RiskRecommendation | null;
  contradictsOnChainPolicy: boolean;
  contradictionNote: string | null;
  groundingVerified: boolean;
  groundingWarnings: string[];
  untrustedOutput?: boolean;
  untrustedReason?: string | null;
  provider: string;
  modelId: string;
  modelVersion: string;
  latencyMs: number | null;
  promptTokens: number | null;
  completionTokens: number | null;
  assessedAtUtc: string;
  degradedReason: string | null;
}

export interface EvidenceProvenanceBreakdown {
  verifiedOnChainFinancialState: {
    verified: boolean;
    source: DataProvenance;
    vaultPolicyId: string;
    vaultAddress: string | null;
    settingsPolicyId: string | null;
    settingsAddress: string | null;
    utxoRef: string | null;
    capitalLovelace: string;
    remainingMaobLovelace: string;
    authorizationEpoch: string;
    settingsPaused: boolean | null;
  };
  clientDeclaredTransactionIntent: {
    source: DataProvenance;
    operation: string;
    requestedAmountLovelace: string;
    recipientAddress: string | null;
    declaredInitiatorKeyHash: string | null;
    declaredAuthority: AuthorityRole;
    cryptographicControlVerified: false;
  };
  verifiedTransactionPreflight: {
    verified: boolean;
    preflightId: string | null;
    sessionStatus: string | null;
    txBodyHash: string | null;
    requiredSigners: string[];
    evaluationKind: "PLUTUS_V3_REAL" | "OFFCHAIN_PREFLIGHT" | "NONE";
    evaluationPassed: boolean;
  };
  verifiedWitnessAuthorization: {
    verified: boolean;
    verifiedSignerKeyHashes: string[];
    note: string;
  };
  ledgerConfirmedTransaction: {
    confirmed: boolean;
    txHash: string | null;
    blockHash: string | null;
    slot: number | null;
  };
  fieldProvenance: {
    vaultPolicyId: DataProvenance;
    vaultAddress: DataProvenance;
    settingsState: DataProvenance;
    capitalLovelace: DataProvenance;
    remainingMaobLovelace: DataProvenance;
    authorizationEpoch: DataProvenance;
    requestedAmountLovelace: DataProvenance;
    recipientAddress: DataProvenance;
    authorityRole: DataProvenance;
    requiredSigners: DataProvenance;
    vaultUtxoRef: DataProvenance;
    txBodyHash: DataProvenance;
    preflightId: DataProvenance;
    evaluationStatus: DataProvenance;
  };
}

export interface DeterministicFinancialFacts {
  operation: "spend" | "deposit" | "renew_budget" | "recover";
  executionStage: "PREFLIGHT_UNEXECUTED" | "ADVISORY_READ_ONLY" | "LEDGER_CONFIRMED";
  currentVaultCapitalLovelace: string;
  projectedVaultCapitalLovelace: string;
  initialEpochMaobLovelace: string;
  currentRemainingMaobLovelace: string;
  projectedRemainingMaobLovelace: string;
  requestedAmountLovelace: string;
  authorizationEpoch: string;
  recipientAddress: string | null;
  summaryLine: string;
}

export interface RiskAssessmentResult {
  requestId: string;
  severity: RiskSeverity;
  score: number;
  factors: RiskFactor[];
  explanation: string;
  recommendation: RiskRecommendation;
  assessedAtUtc: string;
  modelMetadata: SentinelModelMetadata;
  deterministicScore: number;
  deterministicSeverity: RiskSeverity;
  deterministicRecommendation: RiskRecommendation;
  deterministicFinancialFacts?: DeterministicFinancialFacts;
  aiStatus: AiProviderStatus;
  aiAssessment: AiContextualAssessment;
  onChainValidation: {
    reviewState: ReviewState;
    evaluationKind: "PLUTUS_V3_REAL" | "OFFCHAIN_PREFLIGHT";
    passed: boolean;
    protocolAuthorityPrevails: true;
    summary: string;
  };
  binding: {
    preflightId: string | null;
    txBodyHash: string | null;
    vaultUtxoRef: string | null;
    authorizationEpoch: string;
    inputFingerprint: string;
    dataAgeMs: number;
    stale: boolean;
  };
  provenance: {
    primarySource: DataProvenance;
    verifiedServerSide?: boolean;
    clientDeclaredDiscrepancies?: string[];
    historyCount: number;
    historySufficient: boolean;
    rejectedAttemptsCount: number;
    syntheticScenarioId: string | null;
    breakdown?: EvidenceProvenanceBreakdown;
  };
  recommendedHumanActions: string[];
  promptInjectionDetected?: boolean;
  asyncJob?: {
    assessmentId: string;
    status: "PENDING" | "COMPLETED" | "CANCELLED" | "FAILED";
    queuedAtUtc: string;
    completedAtUtc?: string | null;
  };
}

export interface SentinelHealthStatus {
  ok: boolean;
  status: AiProviderStatus;
  provider: string;
  modelId: string;
  modelVersion: string;
  configured: boolean;
  reachable: boolean;
  latencyMs: number | null;
  checkedAtUtc: string;
  costTier: "USD_0_LOCAL_OPEN_WEIGHTS" | "USD_0_FREE_TIER_API" | "DETERMINISTIC_ONLY";
  detail: string;
}
