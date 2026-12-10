import type { LifecycleRecord, TransactionReviewPayload, TxLifecycleStage } from "../domain/types";
import { queryTxStatus } from "./api";

/**
 * Anti-double-submission and transaction integrity guard (RUN007-F07).
 * Prevents double clicks, duplicate txHash submission, spent UTxO reuse,
 * and post-review parameter tampering before signature.
 */
export class TransactionLifecycleGuard {
  private readonly inFlightTxHashes = new Set<string>();
  private readonly lockedUtxoRefs = new Set<string>();

  acquireLock(txHash: string, vaultUtxoRef?: string | null): { ok: boolean; reason?: string } {
    if (this.inFlightTxHashes.has(txHash)) {
      return {
        ok: false,
        reason: `Duplicate submission blocked: transaction ${txHash.slice(0, 12)}... is already in flight.`,
      };
    }
    if (vaultUtxoRef && this.lockedUtxoRefs.has(vaultUtxoRef)) {
      return {
        ok: false,
        reason: `Vault UTxO ${vaultUtxoRef.slice(0, 16)}... already has a pending transaction in flight. Wait for confirmation before reusing inputs.`,
      };
    }
    this.inFlightTxHashes.add(txHash);
    if (vaultUtxoRef) this.lockedUtxoRefs.add(vaultUtxoRef);
    return { ok: true };
  }

  releaseLock(txHash?: string, vaultUtxoRef?: string | null): void {
    if (txHash) this.inFlightTxHashes.delete(txHash);
    if (vaultUtxoRef) this.lockedUtxoRefs.delete(vaultUtxoRef);
  }

  verifyReviewIntegrity(
    reviewed: TransactionReviewPayload,
    signingIntent: {
      operation: TransactionReviewPayload["operation"];
      amountLovelace: string;
      recipientAddress?: string;
      vaultUtxoRef?: string | null;
      txHash?: string;
    },
  ): { ok: boolean; reason?: string } {
    if (reviewed.operation !== signingIntent.operation) {
      return { ok: false, reason: "Integrity violation: operation changed after review." };
    }
    if (reviewed.amountLovelace !== signingIntent.amountLovelace) {
      return { ok: false, reason: "Integrity violation: transaction amount changed after review." };
    }
    if ((reviewed.recipientAddress ?? "") !== (signingIntent.recipientAddress ?? "")) {
      return { ok: false, reason: "Integrity violation: recipient address changed after review." };
    }
    if ((reviewed.vaultUtxoRef ?? "") !== (signingIntent.vaultUtxoRef ?? "")) {
      return { ok: false, reason: "Integrity violation: vault input UTxO changed after review." };
    }
    if ((reviewed.txHash ?? "") !== (signingIntent.txHash ?? "")) {
      return { ok: false, reason: "Integrity violation: transaction hash mismatch before signing." };
    }
    return { ok: true };
  }

  /**
   * Reconcile an ambiguous timeout by querying the TXID on-chain BEFORE
   * allowing any retry (prevents blind duplicate submissions).
   */
  async reconcileUnknownTx(txHash: string): Promise<{
    stage: TxLifecycleStage;
    detail: string;
    canSafelyRetry: boolean;
  }> {
    try {
      const status = await queryTxStatus(txHash);
      if (status.state === "CONFIRMED") {
        return {
          stage: "Confirmed",
          detail: `Reconciled on-chain: confirmed in block ${status.blockHeight ?? "n/a"}. Do NOT resubmit.`,
          canSafelyRetry: false,
        };
      }
      return {
        stage: "Confirmation Unknown",
        detail: "Transaction not yet indexed. Verify UTxO state before retrying to avoid duplicate submission.",
        canSafelyRetry: false,
      };
    } catch {
      return {
        stage: "Confirmation Unknown",
        detail: "Provider unavailable during reconciliation. Retry blocked until chain state is verified.",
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
): LifecycleRecord {
  const now = new Date().toISOString();
  return {
    id: `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
    operationLabel,
    stage,
    txHash,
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
