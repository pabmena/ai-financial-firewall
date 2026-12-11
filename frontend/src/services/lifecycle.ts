import type { LifecycleRecord, TxLifecycleStage } from "../domain/types";
import { queryTxStatus } from "./api";

/**
 * Anti-double-submission and ambiguous-submission lock guard (QA007-06 / FC025-FC027).
 * Retains locks across `Submission Unknown` / `Confirmation Unknown` states so
 * users cannot blindly retry a potentially accepted transaction prior to TXID reconciliation.
 */
export class TransactionLifecycleGuard {
  private readonly inFlightTxHashes = new Set<string>();
  private readonly lockedUtxoRefs = new Set<string>();
  private readonly ambiguousTxHashes = new Set<string>();

  acquireLock(txHash: string, vaultUtxoRef?: string | null): { ok: boolean; reason?: string } {
    if (this.ambiguousTxHashes.has(txHash)) {
      return {
        ok: false,
        reason: `Retry blocked: transaction ${txHash.slice(0, 12)}... is in Submission Unknown state. Reconcile TXID on-chain first.`,
      };
    }
    if (this.inFlightTxHashes.has(txHash)) {
      return {
        ok: false,
        reason: `Duplicate submission blocked: transaction ${txHash.slice(0, 12)}... is already in flight.`,
      };
    }
    if (vaultUtxoRef && this.lockedUtxoRefs.has(vaultUtxoRef)) {
      return {
        ok: false,
        reason: `Vault UTxO ${vaultUtxoRef.slice(0, 16)}... has an in-flight or unreconciled transaction. Reconcile before reusing inputs.`,
      };
    }
    this.inFlightTxHashes.add(txHash);
    if (vaultUtxoRef) this.lockedUtxoRefs.add(vaultUtxoRef);
    return { ok: true };
  }

  /**
   * Mark a transaction as Submission Unknown: keeps the txHash & UTxO lock
   * ACTIVE until explicit TXID/UTxO reconciliation completes (FC026).
   */
  markSubmissionUnknown(txHash: string, vaultUtxoRef?: string | null): void {
    this.ambiguousTxHashes.add(txHash);
    this.inFlightTxHashes.add(txHash);
    if (vaultUtxoRef) this.lockedUtxoRefs.add(vaultUtxoRef);
  }

  isLocked(txHash?: string, vaultUtxoRef?: string | null): boolean {
    if (txHash && (this.inFlightTxHashes.has(txHash) || this.ambiguousTxHashes.has(txHash))) {
      return true;
    }
    if (vaultUtxoRef && this.lockedUtxoRefs.has(vaultUtxoRef)) {
      return true;
    }
    return false;
  }

  releaseLock(txHash?: string, vaultUtxoRef?: string | null): void {
    if (txHash) {
      this.inFlightTxHashes.delete(txHash);
      this.ambiguousTxHashes.delete(txHash);
    }
    if (vaultUtxoRef) this.lockedUtxoRefs.delete(vaultUtxoRef);
  }

  /**
   * Reconcile a `Submission Unknown` / `Confirmation Unknown` transaction on-chain
   * by TXID before allowing any retry (FC027).
   */
  async reconcileUnknownTx(
    txHash: string,
    vaultUtxoRef?: string | null,
    statusFetcher: typeof queryTxStatus = queryTxStatus,
  ): Promise<{
    stage: TxLifecycleStage;
    detail: string;
    canSafelyRetry: boolean;
  }> {
    try {
      const status = await statusFetcher(txHash);
      if (status.state === "CONFIRMED") {
        this.releaseLock(txHash, vaultUtxoRef);
        return {
          stage: "Confirmed",
          detail: `Reconciled on-chain: confirmed in block #${status.blockHeight ?? "n/a"}. Do NOT resubmit.`,
          canSafelyRetry: false,
        };
      }
      return {
        stage: "Submission Unknown",
        detail:
          "Transaction not yet confirmed in a block. Lock retained to prevent double-submission; re-check TXID or verify UTxO before retrying.",
        canSafelyRetry: false,
      };
    } catch {
      return {
        stage: "Submission Unknown",
        detail: "Provider unavailable during reconciliation. Lock retained until chain state is verified.",
        canSafelyRetry: false,
      };
    }
  }
}

export function createLifecycleRecord(
  operationLabel: string,
  stage: TxLifecycleStage,
  detail: string,
  txHash?: string,
  explorerUrl?: string | null,
  vaultUtxoRef?: string | null,
): LifecycleRecord {
  const now = new Date().toISOString();
  return {
    id: `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
    operationLabel,
    stage,
    txHash,
    vaultUtxoRef,
    explorerUrl,
    detail,
    updatedAtUtc: now,
    history: [{ stage, atUtc: now, detail }],
  };
}

export function appendLifecycleStage(
  record: LifecycleRecord,
  stage: TxLifecycleStage,
  detail: string,
  txHash?: string,
  explorerUrl?: string | null,
): LifecycleRecord {
  const now = new Date().toISOString();
  return {
    ...record,
    stage,
    txHash: txHash ?? record.txHash,
    explorerUrl: explorerUrl !== undefined ? explorerUrl : record.explorerUrl,
    detail,
    updatedAtUtc: now,
    history: [...record.history, { stage, atUtc: now, detail }],
  };
}
