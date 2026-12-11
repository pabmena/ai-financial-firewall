import React from "react";
import { AlertTriangle, CheckCircle2, Cpu, Lock, ShieldAlert, X } from "lucide-react";

import { formatLovelaceToAda, formatShortHash } from "../domain/serialization";
import type { RiskSeverity, TransactionReviewPayload } from "../domain/types";

interface TransactionReviewModalProps {
  review: TransactionReviewPayload | null;
  onClose: () => void;
  onConfirmSign: () => void;
  isSigning: boolean;
}

const STATE_LABELS: Record<TransactionReviewPayload["reviewState"], { text: string; cls: string }> = {
  READY_FOR_SIGNATURE: { text: "READY FOR SIGNATURE", cls: "badge-safe" },
  ADVISORY_ONLY: { text: "ADVISORY ONLY (NO PREFLIGHT)", cls: "badge-info" },
  BLOCKED_BY_POLICY: { text: "BLOCKED BY POLICY", cls: "badge-danger" },
  INVALID_AUTHORITY: { text: "INVALID AUTHORITY", cls: "badge-danger" },
  INSUFFICIENT_BUDGET: { text: "INSUFFICIENT BUDGET", cls: "badge-danger" },
  PROTOCOL_PAUSED: { text: "PROTOCOL PAUSED", cls: "badge-warn" },
  STALE_STATE: { text: "STALE STATE", cls: "badge-warn" },
  EVALUATION_FAILED: { text: "EVALUATION FAILED", cls: "badge-danger" },
  PROVIDER_UNAVAILABLE: { text: "PROVIDER UNAVAILABLE", cls: "badge-danger" },
};

const SEVERITY_BADGE: Record<RiskSeverity, string> = {
  LOW: "badge-safe",
  MEDIUM: "badge-warn",
  HIGH: "badge-danger",
  CRITICAL: "badge-danger",
};

export const TransactionReviewModal: React.FC<TransactionReviewModalProps> = ({
  review,
  onClose,
  onConfirmSign,
  isSigning,
}) => {
  if (!review) return null;

  const meta = STATE_LABELS[review.reviewState];
  const risk = review.riskAssessment;
  const triggeredFactors = risk ? risk.factors.filter((f) => f.triggered) : [];

  // Advisory AI NEVER enables a contract-blocked transaction (Layer D prevails unconditionally)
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

        {/* RUN008 — Integrated AI Risk Sentinel Pre-Signature Panel */}
        {risk && (
          <section
            className="card-elevated"
            style={{ marginBottom: 14, borderLeft: "3px solid var(--accent-blue)" }}
            data-testid="tx-review-risk-panel"
          >
            <div
              style={{
                display: "flex",
                flexWrap: "wrap",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 8,
                marginBottom: 10,
              }}
            >
              <strong style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <Cpu size={16} aria-hidden="true" />
                AI Risk Sentinel — Pre-Signature Assessment
              </strong>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                <span className={`badge ${SEVERITY_BADGE[risk.severity]}`} data-testid="tx-risk-severity">
                  Risk: {risk.severity} ({risk.deterministicScore}/100)
                </span>
                <span
                  className={`badge ${
                    risk.aiStatus === "AI_AVAILABLE"
                      ? "badge-info"
                      : risk.aiStatus === "AI_PENDING"
                        ? "badge-neutral"
                        : "badge-warn"
                  }`}
                  data-testid="tx-risk-ai-status"
                >
                  {risk.aiStatus}
                </span>
                <span className="badge badge-neutral">Advisory · Zero Authority</span>
              </div>
            </div>

            {risk.promptInjectionDetected && (
              <div className="banner banner-warn" style={{ marginBottom: 8 }}>
                <div>
                  <strong>Security Notice:</strong> Untrusted input contained a prompt-injection
                  pattern and was neutralized as non-executable telemetry.
                </div>
              </div>
            )}

            {risk.aiAssessment.contradictsOnChainPolicy && risk.aiAssessment.contradictionNote && (
              <div className="banner banner-danger" style={{ marginBottom: 8 }}>
                <div>
                  <strong>Protocol Enforcement Prevails:</strong> {risk.aiAssessment.contradictionNote}
                </div>
              </div>
            )}

            <div style={{ fontSize: "0.86rem", display: "grid", gap: 6 }}>
              {risk.deterministicFinancialFacts && (
                <div
                  style={{
                    padding: "8px 10px",
                    borderRadius: "var(--radius-sm)",
                    background: "var(--bg-surface)",
                    border: "1px solid var(--border-subtle)",
                  }}
                  data-testid="tx-risk-deterministic-facts"
                >
                  <strong>Deterministic Financial Facts (Authoritative · Pre-Signature):</strong>{" "}
                  <span className="mono">{risk.deterministicFinancialFacts.summaryLine}</span>
                </div>
              )}

              <div>
                <strong>Layer A — Deterministic Baseline:</strong> {risk.explanation}
              </div>

              {risk.aiStatus === "AI_PENDING" ? (
                <div
                  style={{
                    padding: 10,
                    borderRadius: "var(--radius-sm)",
                    background: "var(--bg-input)",
                    border: "1px dashed var(--accent-blue)",
                  }}
                  data-testid="tx-risk-ai-pending"
                >
                  <strong>
                    Layer B — Contextual AI Analysis Pending ({risk.aiAssessment.modelId})...
                  </strong>{" "}
                  Running asynchronously without blocking financial preflight or signature consent.
                  {review.operation === "recover"
                    ? " Emergency Recovery operates independently of AI availability."
                    : " Results will attach automatically once ready if transaction parameters remain unchanged."}
                </div>
              ) : risk.aiStatus === "STALE_ASSESSMENT" ? (
                <div
                  className="banner banner-warn"
                  style={{ marginBottom: 0, padding: "8px 10px" }}
                  data-testid="tx-risk-stale-banner"
                >
                  <div>
                    <strong>Assessment Invalidated (STALE_ASSESSMENT):</strong>{" "}
                    {risk.aiAssessment.degradedReason ??
                      "Transaction parameters, vault UTxO, epoch, or Settings state changed after evaluation. Obsolete AI output was discarded."}
                  </div>
                </div>
              ) : risk.aiAssessment.status === "AI_AVAILABLE" &&
                risk.aiAssessment.contextualExplanation ? (
                <div
                  style={{
                    padding: 10,
                    borderRadius: "var(--radius-sm)",
                    background: "var(--bg-input)",
                    border: "1px solid var(--border-subtle)",
                  }}
                  data-testid="tx-risk-ai-analysis"
                >
                  <div>
                    <strong>
                      Layer B — Genuine AI Contextual Analysis ({risk.aiAssessment.modelId} ·{" "}
                      {risk.aiAssessment.latencyMs ?? 0} ms):
                    </strong>{" "}
                    {risk.aiAssessment.contextualExplanation}
                  </div>
                  {risk.aiAssessment.detectedPatterns.length > 0 && (
                    <div style={{ marginTop: 4, color: "var(--text-secondary)" }}>
                      <strong>Patterns:</strong> {risk.aiAssessment.detectedPatterns.join(" · ")}
                    </div>
                  )}
                  {risk.aiAssessment.uncertainties.length > 0 && (
                    <div style={{ marginTop: 4, color: "var(--text-muted)" }}>
                      <strong>Uncertainties:</strong> {risk.aiAssessment.uncertainties.join(" · ")}
                    </div>
                  )}
                </div>
              ) : (
                <div
                  className="banner banner-warn"
                  style={{ marginBottom: 0, padding: "8px 10px" }}
                  data-testid="tx-risk-degraded-banner"
                >
                  <div>
                    <strong>Degraded AI Mode ({risk.aiStatus}):</strong>{" "}
                    {risk.aiAssessment.degradedReason ??
                      "External/local AI inference unavailable. Deterministic Layer A and Cardano Plutus V3 enforcement remain active. Absence of AI does not imply absence of risk."}
                  </div>
                </div>
              )}

              {triggeredFactors.length > 0 && (
                <div>
                  <strong>Triggered Evidence Signals ({triggeredFactors.length}):</strong>{" "}
                  {triggeredFactors
                    .slice(0, 5)
                    .map((f) => `${f.code} [${f.observedValue}]`)
                    .join(" · ")}
                </div>
              )}

              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  justifyContent: "space-between",
                  gap: 8,
                  color: "var(--text-muted)",
                  fontSize: "0.78rem",
                }}
              >
                <span>
                  Advisory Recommendation: <strong>{risk.recommendation}</strong>
                </span>
                <span className="mono" data-testid="tx-risk-fingerprint">
                  Fingerprint: {risk.binding.inputFingerprint.slice(0, 16)} · Age:{" "}
                  {Math.round(risk.binding.dataAgeMs / 1000)}s · Source: {risk.provenance.primarySource}
                </span>
              </div>
            </div>
          </section>
        )}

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
