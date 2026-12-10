import React from "react";
import { Ban, Cpu, ShieldAlert, ShieldCheck } from "lucide-react";

const SCHEMA_SNIPPET = `export interface RiskAssessmentRequest {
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
}

export interface RiskAssessmentResult {
  requestId: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  score: number;
  factors: RiskFactor[];
  explanation: string;
  recommendation:
    | "ALLOW_UNDER_ONCHAIN_MAOB"
    | "REQUIRE_HUMAN_REVIEW"
    | "RECOMMEND_HOLD_AND_VERIFY"
    | "RECOMMEND_SETTINGS_PAUSE";
  assessedAtUtc: string;
  modelMetadata: {
    modelId: string;
    modelVersion: string;
    mode: "ADVISORY_READ_ONLY";
    hasFinancialAuthority: false;
    canSignTransactions: false;
    canModifyMaob: false;
    canBypassValidators: false;
  };
}`;

export const RiskSentinelView: React.FC = () => {
  return (
    <div className="stack-md" data-testid="sentinel-view">
      <div className="section-header">
        <div>
          <h2 className="section-title">AI Risk Sentinel</h2>
          <p className="section-desc">
            Deterministic baseline risk intelligence layer — strictly advisory, zero financial
            authority.
          </p>
        </div>
        <span className="badge badge-warn" data-testid="sentinel-roadmap-badge">
          Planned for RUN008 · Not Active Yet
        </span>
      </div>

      <div className="banner banner-warn" role="status" data-testid="sentinel-pending-banner">
        <div>
          <strong>
            <ShieldAlert size={16} aria-hidden="true" /> AI Risk Sentinel — Integration planned for
            RUN008.
          </strong>
          <div style={{ marginTop: 4 }}>
            No synthetic or mocked risk scores are displayed as real ML inference in RUN007. Typed
            TypeScript integration contracts are frozen below so RUN008 plugs cleanly into the
            existing Transaction Review flow without modifying on-chain security invariants.
          </div>
        </div>
      </div>

      <div className="grid-2">
        <article className="card">
          <h3 className="card-title">
            <Ban size={18} aria-hidden="true" style={{ color: "#fca5a5" }} />
            Explicit Non-Authority Guarantees (Architectural Invariant)
          </h3>
          <p className="section-desc" style={{ marginBottom: 12 }}>
            Even if the future AI Risk Sentinel is compromised, offline, or produces an erroneous
            score, Cardano Plutus V3 validators enforce all financial boundaries independently.
          </p>
          <ul style={{ margin: 0, paddingLeft: 20, display: "grid", gap: 8 }}>
            <li>
              <strong>Cannot sign transactions automatically:</strong> No private key custody or
              automated signing path.
            </li>
            <li>
              <strong>Cannot custody treasury funds:</strong> Funds remain locked strictly inside
              the authenticated Plutus V3 vault UTxO.
            </li>
            <li>
              <strong>Cannot renew or expand MAOB:</strong> Only the independent{" "}
              <code>Renewal Authority</code> can advance Authorization Epoch.
            </li>
            <li>
              <strong>Cannot bypass on-chain validators:</strong> Ledger Phase-2 validation remains
              the sole financial authority (INV10).
            </li>
            <li>
              <strong>Cannot modify policies without authority:</strong> Settings pause/unpause
              requires independent <code>Settings Authority</code>.
            </li>
            <li>
              <strong>Cannot execute autonomous recovery:</strong> Terminal recovery requires
              independent <code>Recovery Authority</code> and fixed destination.
            </li>
          </ul>
        </article>

        <article className="card">
          <h3 className="card-title">
            <ShieldCheck size={18} aria-hidden="true" style={{ color: "#6ee7b7" }} />
            Planned RUN008 Capabilities
          </h3>
          <ul style={{ margin: 0, paddingLeft: 20, display: "grid", gap: 8 }}>
            <li>
              Deterministic anomaly scoring against historical treasury spending velocity, recipient
              novelty, and remaining epoch MAOB ratio.
            </li>
            <li>
              Pre-signature risk factor explanations rendered inside the{" "}
              <code>Transaction Review</code> panel before human CIP-30 consent.
            </li>
            <li>
              Explicit degradation: if the AI Risk Sentinel service is unavailable, the protocol
              continues enforcing on-chain MAOB and recovery guarantees without lockup.
            </li>
          </ul>
        </article>
      </div>

      <section className="card">
        <h3 className="card-title">
          <Cpu size={18} aria-hidden="true" />
          Frozen Typed Integration Contracts (<code>frontend/src/domain/types.ts</code>)
        </h3>
        <pre
          className="mono"
          style={{
            margin: 0,
            padding: 16,
            background: "var(--bg-input)",
            borderRadius: "var(--radius-md)",
            border: "1px solid var(--border-subtle)",
            overflowX: "auto",
            fontSize: "0.82rem",
          }}
        >
          {SCHEMA_SNIPPET}
        </pre>
      </section>
    </div>
  );
};
