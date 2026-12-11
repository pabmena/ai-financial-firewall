import React from "react";
import { AlertTriangle, CheckCircle2, Lock, ShieldAlert, X } from "lucide-react";

import { formatLovelaceToAda, formatShortHash } from "../domain/serialization";
import type { TransactionReviewPayload } from "../domain/types";

interface TransactionReviewModalProps {
  review: TransactionReviewPayload | null;
  onClose: () => void;
  onConfirmSign: () => void;
  isSigning: boolean;
}

const STATE_LABELS: Record<TransactionReviewPayload["reviewState"], { text: string; cls: string }> = {
  READY_FOR_SIGNATURE: { text: "READY FOR SIGNATURE", cls: "badge-safe" },
  BLOCKED_BY_POLICY: { text: "BLOCKED BY POLICY", cls: "badge-danger" },
  INVALID_AUTHORITY: { text: "INVALID AUTHORITY", cls: "badge-danger" },
  INSUFFICIENT_BUDGET: { text: "INSUFFICIENT BUDGET", cls: "badge-danger" },
  PROTOCOL_PAUSED: { text: "PROTOCOL PAUSED", cls: "badge-warn" },
  STALE_STATE: { text: "STALE STATE", cls: "badge-warn" },
  EVALUATION_FAILED: { text: "EVALUATION FAILED", cls: "badge-danger" },
  PROVIDER_UNAVAILABLE: { text: "PROVIDER UNAVAILABLE", cls: "badge-danger" },
};

export const TransactionReviewModal: React.FC<TransactionReviewModalProps> = ({
  review,
  onClose,
  onConfirmSign,
  isSigning,
}) => {
  if (!review) return null;

  const meta = STATE_LABELS[review.reviewState];
  const canSign =
    review.reviewState === "READY_FOR_SIGNATURE" &&
    review.evaluation.passed &&
    Boolean(review.preflightId) &&
    Boolean(review.unsignedTxCbor) &&
    !review.isPublicDemoProtected;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="tx-review-title"
      data-testid="tx-review-modal"
    >
      <div className="modal-card">
        <div className="modal-header">
          <div>
            <h2 id="tx-review-title" className="card-title" style={{ margin: 0 }}>
              <Lock size={18} aria-hidden="true" />
              Pre-Signature Transaction Review
            </h2>
            <p className="section-desc" style={{ marginTop: 2 }}>
              Bound to server preflight session ({review.preflightId ?? "unassigned"}). CIP-30
              witnesses are assembled and verified against this exact body before submission.
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose} aria-label="Close review">
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 14 }}>
          <span className={`badge ${meta.cls}`} data-testid="tx-review-state">
            {review.reviewState === "READY_FOR_SIGNATURE" ? (
              <CheckCircle2 size={14} aria-hidden="true" />
            ) : (
              <ShieldAlert size={14} aria-hidden="true" />
            )}
            {meta.text}
          </span>

          <span
            className={`badge ${
              review.evaluation.kind === "PLUTUS_V3_REAL" ? "badge-info" : "badge-neutral"
            }`}
            data-testid="tx-eval-kind"
          >
            {review.evaluation.kind === "PLUTUS_V3_REAL"
              ? "Plutus V3 Real Evaluation"
              : "Off-Chain Preflight Only (Fail-Closed)"}
          </span>

          <span
            className={`badge ${
              review.protocolStatus === "OPERATIONAL"
                ? "badge-safe"
                : review.protocolStatus === "PAUSED"
                  ? "badge-warn"
                  : "badge-neutral"
            }`}
          >
            Settings: {review.protocolStatus}
          </span>
        </div>

        {review.rejectionReason && (
          <div className="banner banner-danger" role="alert" data-testid="tx-rejection-banner">
            <div>
              <strong>Operation Blocked:</strong> {review.rejectionReason}
            </div>
          </div>
        )}

        {review.warnings.map((w, i) => (
          <div key={i} className="banner banner-warn">
            <div>
              <AlertTriangle size={14} aria-hidden="true" /> {w}
            </div>
          </div>
        ))}

        <div className="card-elevated" style={{ marginBottom: 14 }}>
          <div className="kv-list">
            <div className="kv-key">Operation</div>
            <div className="kv-val">
              <strong>{review.operationLabel}</strong>
            </div>

            <div className="kv-key">Amount</div>
            <div className="kv-val mono">
              {formatLovelaceToAda(review.amountLovelace, 6)} tADA ({review.amountLovelace}{" "}
              lovelace)
            </div>

            {review.recipientAddress && (
              <>
                <div className="kv-key">Recipient</div>
                <div className="kv-val mono">{review.recipientAddress}</div>
              </>
            )}

            <div className="kv-key">Target Vault / Script</div>
            <div className="kv-val mono">{formatShortHash(review.vaultAddress, 18, 12)}</div>

            <div className="kv-key">Required Authority</div>
            <div className="kv-val">
              <strong>{review.requiredAuthority}</strong> (Connected:{" "}
              <span>{review.connectedAuthority}</span>)
            </div>

            <div className="kv-key">Capital (Before → Projected)</div>
            <div className="kv-val mono">
              {formatLovelaceToAda(review.capitalBeforeLovelace, 2)} tADA →{" "}
              <strong>{formatLovelaceToAda(review.capitalProjectedLovelace, 2)} tADA</strong>
            </div>

            <div className="kv-key">MAOB (Before → Projected)</div>
            <div className="kv-val mono">
              {formatLovelaceToAda(review.maobBeforeLovelace, 2)} tADA →{" "}
              <strong>{formatLovelaceToAda(review.maobProjectedLovelace, 2)} tADA</strong>
            </div>

            <div className="kv-key">Epoch (Before → Projected)</div>
            <div className="kv-val mono">
              {review.epochBefore} → {review.epochProjected}
            </div>

            <div className="kv-key">Network Fee</div>
            <div className="kv-val mono">
              {formatLovelaceToAda(review.estimatedFeeLovelace, 6)} tADA (external fee payer)
            </div>

            <div className="kv-key">Collateral Input</div>
            <div className="kv-val mono">{review.collateralRef ?? "Not assigned yet"}</div>

            <div className="kv-key">Evaluation Detail</div>
            <div className="kv-val">
              {review.evaluation.message}
              {review.evaluation.category ? ` [${review.evaluation.category}]` : ""}
            </div>

            {review.txHash && (
              <>
                <div className="kv-key">Locked TX Hash</div>
                <div className="kv-val mono" data-testid="tx-review-hash">
                  {review.txHash}
                </div>
              </>
            )}
          </div>
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className={`btn ${review.operation === "recover" ? "btn-danger" : "btn-primary"}`}
            disabled={!canSign || isSigning}
            onClick={onConfirmSign}
            data-testid="confirm-sign-btn"
          >
            {isSigning
              ? "Awaiting CIP-30 Signature..."
              : review.isPublicDemoProtected
                ? "Public Demo Vault Protected (Server Read-Only)"
                : "Sign Witness Set with CIP-30 Wallet"}
          </button>
        </div>
      </div>
    </div>
  );
};
