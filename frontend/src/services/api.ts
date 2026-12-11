import type {
  CollateralCheckResult,
  LiveVaultData,
  ManifestsAuditPayload,
  NetworkStatusData,
  PublicSettingsManifest,
  PublicVaultManifest,
  RiskAssessmentResult,
  SentinelHealthStatus,
  WalletReconcileResult,
} from "../domain/types";

const DEFAULT_TIMEOUT_MS = 20_000;

async function fetchJsonWithTimeout<T>(url: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS);
  try {
    const resp = await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...(init?.headers ?? {}),
      },
    });
    const text = await resp.text();
    const data = text ? (JSON.parse(text) as T & { error?: string }) : ({} as T & { error?: string });
    if (!resp.ok) {
      throw new Error(data?.error ?? `Provider API HTTP ${resp.status}`);
    }
    return data;
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new Error("Request timed out waiting for blockchain provider.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchNetworkStatus(): Promise<NetworkStatusData> {
  return fetchJsonWithTimeout<NetworkStatusData>("/api/network/status");
}

export async function fetchLiveVaults(): Promise<LiveVaultData> {
  return fetchJsonWithTimeout<LiveVaultData>("/api/vaults/live");
}

export async function inspectCustomVault(
  vaultManifest: PublicVaultManifest,
  settingsManifest?: PublicSettingsManifest,
): Promise<LiveVaultData> {
  return fetchJsonWithTimeout<LiveVaultData>("/api/vaults/inspect", {
    method: "POST",
    body: JSON.stringify({ vaultManifest, settingsManifest }),
  });
}

export async function fetchManifestsAndAudit(): Promise<ManifestsAuditPayload> {
  return fetchJsonWithTimeout<ManifestsAuditPayload>("/api/manifests");
}

export async function checkWalletCollateral(address: string): Promise<CollateralCheckResult> {
  const encoded = encodeURIComponent(address.trim());
  return fetchJsonWithTimeout<CollateralCheckResult>(`/api/collateral/check?address=${encoded}`);
}

export async function reconcileWalletUtxos(payload: {
  addresses: string[];
  walletUtxoCborHexes?: string[];
  walletUtxoRefs?: string[];
}): Promise<WalletReconcileResult> {
  return fetchJsonWithTimeout<WalletReconcileResult>("/api/wallet/reconcile", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export interface PreflightRequest {
  operation:
    | "spend"
    | "deposit"
    | "renew_budget"
    | "recover"
    | "create_vault"
    | "settings_launch"
    | "settings_propose"
    | "settings_apply";
  payerAddress: string;
  payerAddresses?: string[];
  expectedVaultUtxoRef?: string | null;
  walletUtxoCborHexes?: string[];
  walletReportedUtxoRefs?: string[];
  vaultManifest?: PublicVaultManifest;
  settingsManifest?: PublicSettingsManifest;
  amountLovelace?: string;
  recipientAddress?: string;
  newBudgetLovelace?: string;
  capitalLovelace?: string;
  initialBudgetLovelace?: string;
  operatorKeyHash?: string;
  renewalAuthorityKeyHash?: string;
  recoveryAuthorityKeyHash?: string;
  recoveryDestination?: string;
  paused?: boolean;
  applyDelayMs?: number;
  connectedAuthority?: string;
  initiatorKeyHash?: string;
  skipAi?: boolean;
  untrustedMemo?: string;
}

export interface PreflightApiResponse {
  ok: boolean;
  preflightId?: string;
  assessmentId?: string;
  reviewState: string;
  category?: string;
  rejectionLayer?: string;
  code?: string;
  error?: string;
  txHash?: string;
  unsignedTxCbor?: string;
  estimatedFeeLovelace?: string;
  requiredSigners?: string[];
  collateralRef?: string;
  vaultUtxoRef?: string;
  fixedRecoveryDestination?: string;
  pendingVaultManifest?: PublicVaultManifest;
  pendingSettingsManifest?: PublicSettingsManifest;
  applyAfter?: number;
  settingsOwnershipModel?: "OWN_SETTINGS" | "SHARED_SETTINGS";
  riskAssessment?: RiskAssessmentResult;
  evaluation?: {
    kind: "PLUTUS_V3_REAL" | "OFFCHAIN_PREFLIGHT";
    passed: boolean;
    message: string;
  };
  before?: {
    capitalLovelace: string;
    remainingBudgetLovelace: string;
    epoch: string;
  };
  after?: {
    capitalLovelace: string;
    remainingBudgetLovelace: string;
    epoch: string;
    recoveredLovelace?: string;
  };
}

export async function requestTxPreflight(payload: PreflightRequest): Promise<PreflightApiResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30_000);
  try {
    const resp = await fetch("/api/tx/preflight", {
      method: "POST",
      signal: controller.signal,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(payload),
    });
    return (await resp.json()) as PreflightApiResponse;
  } finally {
    clearTimeout(timer);
  }
}

export interface SubmitApiResponse {
  ok: boolean;
  txHash?: string;
  verifiedTxHash?: string;
  bodyHashVerifiedBeforeSubmit?: boolean;
  vkeyWitnessCount?: number;
  explorerUrl?: string | null;
  ambiguousSubmission?: boolean;
  pendingVaultManifest?: PublicVaultManifest | null;
  pendingSettingsManifest?: PublicSettingsManifest | null;
  code?: string;
  error?: string;
}

/**
 * Submit a CIP-30 witness set CBOR (returned by `api.signTx(unsignedTxCbor, true)`)
 * bound to its short-lived server `preflightId` (QA007-01 & QA007-02).
 */
export async function submitWitnessSet(params: {
  preflightId: string;
  witnessSetCbor: string;
}): Promise<SubmitApiResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);
  try {
    const resp = await fetch("/api/tx/submit", {
      method: "POST",
      signal: controller.signal,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(params),
    });
    return (await resp.json()) as SubmitApiResponse;
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      return {
        ok: false,
        ambiguousSubmission: true,
        error: "Submission request timed out. Transaction may have been accepted by the node; reconcile TXID before retrying.",
      };
    }
    return {
      ok: false,
      ambiguousSubmission: true,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function queryTxStatus(txHash: string): Promise<{
  ok: boolean;
  state: "CONFIRMED" | "PENDING";
  txHash: string;
  blockHash?: string | null;
  blockHeight?: number | null;
}> {
  return fetchJsonWithTimeout(`/api/tx/status/${encodeURIComponent(txHash)}`);
}

export async function reconcileTxSession(params: {
  preflightId?: string;
  txHash?: string;
}): Promise<{
  ok: boolean;
  reconciliation: {
    preflightId: string | null;
    txHash: string | null;
    previousStatus: string | null;
    newStatus: string | null;
    outcome: string;
    locksReleased: boolean;
    reason: string;
  };
}> {
  return fetchJsonWithTimeout("/api/tx/reconcile", {
    method: "POST",
    body: JSON.stringify(params),
  });
}

// ---------------------------------------------------------------------------
// RUN008 — AI Risk Sentinel API (Strictly Read-Only, Advisory, Server-Side)
// ---------------------------------------------------------------------------
export async function fetchSentinelHealth(): Promise<SentinelHealthStatus> {
  return fetchJsonWithTimeout<SentinelHealthStatus>("/api/sentinel/health");
}

export interface SentinelHistoryPayload {
  ok: boolean;
  health: SentinelHealthStatus;
  assessments: RiskAssessmentResult[];
  scenarios: Array<{
    id: "SCENARIO_A" | "SCENARIO_B" | "SCENARIO_C" | "SCENARIO_D";
    title: string;
    subtitle: string;
    provenance: "SYNTHETIC_SCENARIO";
    narrative: string;
  }>;
  vaultHistoryCount: number;
  rejectedAttemptsCount: number;
}

export async function fetchSentinelHistory(vaultPolicyId?: string): Promise<SentinelHistoryPayload> {
  const qs = vaultPolicyId ? `?vaultPolicyId=${encodeURIComponent(vaultPolicyId)}` : "";
  return fetchJsonWithTimeout<SentinelHistoryPayload>(`/api/sentinel/history${qs}`);
}

export async function requestSentinelAssess(payload: {
  vaultPolicyId: string;
  authorizationEpoch: string;
  operation: "spend" | "deposit" | "renew_budget" | "recover";
  requestedAmountLovelace: string;
  remainingMaobLovelace: string;
  initialMaobLovelace?: string;
  vaultCapitalLovelace: string;
  recipientAddress?: string;
  initiatorKeyHash?: string;
  connectedAuthority?: string;
  requiredAuthority?: string;
  settingsPaused?: boolean | null;
  vaultUtxoRef?: string | null;
  txBodyHash?: string | null;
  preflightId?: string | null;
  reviewState?: string;
  evaluationPassed?: boolean;
  evaluationMessage?: string;
  staleUtxoDetected?: boolean;
  networkMismatchDetected?: boolean;
  providerInconsistent?: boolean;
  untrustedMemo?: string;
  skipAi?: boolean;
  asyncAi?: boolean;
  verifyOnChain?: boolean;
}): Promise<{ ok: boolean; assessment: RiskAssessmentResult }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 35_000);
  try {
    const resp = await fetch("/api/sentinel/assess", {
      method: "POST",
      signal: controller.signal,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(payload),
    });
    const data = (await resp.json()) as { ok: boolean; assessment: RiskAssessmentResult; error?: string };
    if (!resp.ok) throw new Error(data.error ?? `Sentinel API HTTP ${resp.status}`);
    return data;
  } finally {
    clearTimeout(timer);
  }
}

export async function pollSentinelAssessment(
  assessmentId: string,
  params?: { expectedFingerprint?: string; vaultUtxoRef?: string | null },
): Promise<{
  ok: boolean;
  valid: boolean;
  invalidationReason: string | null;
  assessment: RiskAssessmentResult;
}> {
  const qs = new URLSearchParams();
  if (params?.expectedFingerprint) qs.set("expectedFingerprint", params.expectedFingerprint);
  if (params?.vaultUtxoRef) qs.set("vaultUtxoRef", params.vaultUtxoRef);
  const query = qs.toString() ? `?${qs.toString()}` : "";
  return fetchJsonWithTimeout(
    `/api/sentinel/assessment/${encodeURIComponent(assessmentId)}${query}`,
  );
}

export async function cancelSentinelAssessment(
  assessmentId: string,
  reason?: string,
): Promise<{ ok: boolean; assessmentId: string; cancelled: boolean }> {
  return fetchJsonWithTimeout(
    `/api/sentinel/assessment/${encodeURIComponent(assessmentId)}/cancel`,
    {
      method: "POST",
      body: JSON.stringify({ reason }),
    },
  );
}

export async function runSentinelScenario(params: {
  scenarioId: "SCENARIO_A" | "SCENARIO_B" | "SCENARIO_C" | "SCENARIO_D";
  vaultPolicyId?: string;
  skipAi?: boolean;
}): Promise<{ ok: boolean; scenarioId: string; assessment: RiskAssessmentResult }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 35_000);
  try {
    const resp = await fetch("/api/sentinel/scenario", {
      method: "POST",
      signal: controller.signal,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(params),
    });
    const data = (await resp.json()) as {
      ok: boolean;
      scenarioId: string;
      assessment: RiskAssessmentResult;
      error?: string;
    };
    if (!resp.ok) throw new Error(data.error ?? `Scenario API HTTP ${resp.status}`);
    return data;
  } finally {
    clearTimeout(timer);
  }
}
