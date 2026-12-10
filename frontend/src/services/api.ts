import type {
  CollateralCheckResult,
  LiveVaultData,
  ManifestsAuditPayload,
  NetworkStatusData,
} from "../domain/types";

const DEFAULT_TIMEOUT_MS = 15_000;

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

export async function fetchManifestsAndAudit(): Promise<ManifestsAuditPayload> {
  return fetchJsonWithTimeout<ManifestsAuditPayload>("/api/manifests");
}

export async function checkWalletCollateral(address: string): Promise<CollateralCheckResult> {
  const encoded = encodeURIComponent(address.trim());
  return fetchJsonWithTimeout<CollateralCheckResult>(`/api/collateral/check?address=${encoded}`);
}

export interface PreflightRequest {
  operation: "spend" | "deposit" | "renew_budget" | "recover" | "create_vault" | "settings_propose";
  payerAddress: string;
  expectedVaultUtxoRef?: string | null;
  walletReportedUtxoRefs?: string[];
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
}

export interface PreflightApiResponse {
  ok: boolean;
  reviewState: string;
  category?: string;
  error?: string;
  txHash?: string;
  unsignedTxCbor?: string;
  collateralRef?: string;
  vaultUtxoRef?: string;
  fixedRecoveryDestination?: string;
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
  const timer = setTimeout(() => controller.abort(), 25_000);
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

export async function submitSignedTx(
  signedTxCbor: string,
  expectedTxHash?: string,
): Promise<{ ok: boolean; txHash?: string; explorerUrl?: string | null; error?: string }> {
  const resp = await fetch("/api/tx/submit", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ signedTxCbor, expectedTxHash }),
  });
  return (await resp.json()) as { ok: boolean; txHash?: string; explorerUrl?: string | null; error?: string };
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
