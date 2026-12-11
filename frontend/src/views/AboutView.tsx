import React from "react";
import { CheckCircle2, Clock, DollarSign, Layers, Shield, Target, Users } from "lucide-react";

export const AboutView: React.FC = () => {
  return (
    <div className="stack-md" data-testid="about-view">
      <div className="section-header">
        <div>
          <h2 className="section-title">Business Overview &amp; Technical Scope</h2>
          <p className="section-desc">
            AI detects risk. Cardano enforces financial boundaries. Quality Engineering verifies
            both.
          </p>
        </div>
        <span className="badge badge-info">Cardano DevX Hackathon 2026 · Release Candidate MVP</span>
      </div>

      <div className="grid-2">
        <article className="card">
          <h3 className="card-title">
            <Target size={18} aria-hidden="true" />
            The Business Problem
          </h3>
          <p style={{ marginTop: 0, color: "var(--text-secondary)" }}>
            Organizations operating on-chain treasuries, automated payment pipelines, and emerging
            agentic AI workflows face concentrated single-point-of-failure exposure when spending
            relies on an unrestricted hot key: if that operational key, backend script, or AI agent
            is compromised, a single-key wallet without on-chain epoch spend caps can expose the
            entire balance controlled by that key in a single unauthorized transaction.
          </p>
          <p style={{ marginBottom: 0, color: "var(--text-secondary)" }}>
            <strong>AI Financial Firewall (C11 V4)</strong> shifts treasury risk containment from
            off-chain servers onto Cardano Plutus V3 smart contracts via a cumulative{" "}
            <strong>Maximum Authorized Outflow Budget (MAOB)</strong> per Authorization Epoch,
            independent authority separation, and immutable fixed-destination emergency recovery.
          </p>
        </article>

        <article className="card">
          <h3 className="card-title">
            <Users size={18} aria-hidden="true" />
            Target Segments
          </h3>
          <ul style={{ margin: 0, paddingLeft: 20, display: "grid", gap: 6, color: "var(--text-secondary)" }}>
            <li>
              <strong>Cardano DeFi Protocols:</strong> Bound operational liquidity, incentives, and
              automated keeper wallets without exposing full protocol reserves.
            </li>
            <li>
              <strong>DAOs:</strong> Enforce epoch-scoped disbursement limits for working groups and
              grants under verifiable on-chain governance.
            </li>
            <li>
              <strong>Web3 Treasury Teams &amp; Agentic AI Workflows:</strong> Give operators and
              autonomous agents bounded on-chain budgets enforced deterministically even if prompts
              or models are compromised.
            </li>
          </ul>
        </article>
      </div>

      {/* Business Model V1.0 — Commercial Hypothesis */}
      <section className="card" data-testid="business-model-v1-card">
        <div className="section-header" style={{ marginBottom: 12 }}>
          <div>
            <h3 className="card-title" style={{ margin: 0 }}>
              <DollarSign size={18} aria-hidden="true" />
              Business Model V1.0 — Non-Custodial SaaS Control Plane
            </h3>
            <p className="section-desc" style={{ marginTop: 2 }}>
              Commercial hypothesis for the Business Phase pitch (no realized revenue or live
              billing claimed). Strictly non-custodial with zero mandatory percentage fees on funds.
            </p>
          </div>
          <span className="badge badge-warn">Commercial Hypothesis</span>
        </div>

        <div className="grid-4" style={{ marginBottom: 14 }}>
          <div className="kpi-card">
            <div className="kpi-label">Blended ARPA</div>
            <div className="kpi-value">USD 194/mo</div>
            <div className="kpi-sub">70% Team · 25% Pro · 5% Ent</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Contribution Margin</div>
            <div className="kpi-value">75.5%</div>
            <div className="kpi-sub">$146.50 contrib · $47.50 avg var</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Break-Even</div>
            <div className="kpi-value">21 Orgs</div>
            <div className="kpi-sub">At $3,000/mo fixed cost assumption</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">40-Org Scenario</div>
            <div className="kpi-value">$7,760 MRR</div>
            <div className="kpi-sub">$93,120 ARR · $2,860/mo op result</div>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Tier (Proposed)</th>
                <th>Monthly Price</th>
                <th>Hypothetical Mix</th>
                <th>Est. Variable Cost</th>
                <th>Scope &amp; Future Roadmap Notes</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>Team</strong></td>
                <td className="mono">USD 99/mo</td>
                <td className="mono">70%</td>
                <td className="mono">USD 25/mo</td>
                <td>Early-stage DAOs &amp; protocol teams; policy console &amp; local/advisory Sentinel</td>
              </tr>
              <tr>
                <td><strong>Professional</strong></td>
                <td className="mono">USD 299/mo</td>
                <td className="mono">25%</td>
                <td className="mono">USD 70/mo</td>
                <td>Multi-vault treasury monitoring, alert webhooks &amp; audit exports (commercial roadmap)</td>
              </tr>
              <tr>
                <td><strong>Enterprise</strong></td>
                <td className="mono">from USD 999/mo</td>
                <td className="mono">5%</td>
                <td className="mono">USD 250/mo</td>
                <td>High-TVL protocols, dedicated deployment support &amp; custom SLA (commercial roadmap)</td>
              </tr>
            </tbody>
          </table>
        </div>

        <p className="section-desc" style={{ marginTop: 10, marginBottom: 0 }}>
          <strong>Ecosystem Context:</strong> Aligned with institutional infrastructure gaps
          highlighted by the <em>AlphaGrowth — Cardano DeFi Ecosystem Audit</em> (September 2026,
          Cardano PRIME initiative): programmable treasury controls, AI &amp; agentic DeFi
          guardrails, and runtime threat detection.
        </p>
      </section>

      <div className="grid-3">
        <article className="card">
          <h3 className="card-title">
            <Shield size={17} aria-hidden="true" />
            Compromise Scenarios Addressed
          </h3>
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: "0.88rem", color: "var(--text-secondary)" }}>
            <li>Compromised operational signing key attempting full vault drain.</li>
            <li>Manipulated frontend, backend, or direct script interaction bypassing UI rules.</li>
            <li>Operator attempting self-renewal of budget or unauthorized recovery redirection.</li>
            <li>Deposit-based budget replenishment bypass attempts (blocked by INV04).</li>
            <li>Unavailable or prompt-injected AI risk layer (protocol remains deterministic).</li>
          </ul>
        </article>

        <article className="card">
          <h3 className="card-title">
            <Layers size={17} aria-hidden="true" />
            Cardano Enforcement &amp; Quality Engineering
          </h3>
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: "0.88rem", color: "var(--text-secondary)" }}>
            <li>
              <strong>Aiken Plutus V3 Multivalidator:</strong> Authenticated one-shot State NFT (
              <code>policyId === scriptHash</code>) and strict inline datum continuation.
            </li>
            <li>
              <strong>ContractsLibrary Integration:</strong> Authentic on-chain{" "}
              <code>Settings</code> pause/unpause circuit breaker.
            </li>
            <li>
              <strong>Quality Engineering:</strong> 65 Aiken tests (53 unit + 12 property; 1,253
              standard checks and 12,000 historical RUN009 generative iterations), 5/5 killed
              security mutants, 28 audited Preprod txs with 0 lovelace discrepancy, and Playwright
              visual/WCAG 2.2 AA certification.
            </li>
          </ul>
        </article>

        <article className="card">
          <h3 className="card-title">
            <Clock size={17} aria-hidden="true" />
            Honest Scope &amp; Limitations
          </h3>
          <p style={{ marginTop: 0, fontSize: "0.86rem", color: "var(--text-secondary)" }}>
            This software is an <strong>individual hackathon Testnet MVP</strong> built by Pablo
            Ariel Menardi for the Cardano DevX Hackathon 2026. It is verified on Cardano Preprod and
            local Yaci DevKit, and is <strong>not</strong> an independently audited Mainnet
            production custody system. No commercial clients or live revenue are claimed.
          </p>
        </article>
      </div>

      <section className="card">
        <h3 className="card-title">Implemented &amp; Verified Capabilities vs. Commercial Roadmap</h3>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Capability</th>
                <th>Status</th>
                <th>Verification Evidence</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Protected Treasury Vault + MAOB + Independent Authorities (Plutus V3)</td>
                <td>
                  <span className="badge badge-safe">
                    <CheckCircle2 size={12} aria-hidden="true" /> Implemented &amp; Verified (Preprod)
                  </span>
                </td>
                <td>Blueprint SHA-256 preserved; 0 lovelace discrepancy across 28 Preprod txs.</td>
              </tr>
              <tr>
                <td>ContractsLibrary Settings Pause/Unpause &amp; Independent Terminal Recovery</td>
                <td>
                  <span className="badge badge-safe">
                    <CheckCircle2 size={12} aria-hidden="true" /> Implemented &amp; Verified (Preprod)
                  </span>
                </td>
                <td>Verified isolated pause rejection (PP031) and zero-MAOB + paused recovery (OBS04).</td>
              </tr>
              <tr>
                <td>Enterprise Treasury Protection Console, Simulator, CIP-30 &amp; Audit Center</td>
                <td>
                  <span className="badge badge-safe">
                    <CheckCircle2 size={12} aria-hidden="true" /> Implemented &amp; Verified
                  </span>
                </td>
                <td>Live Preprod Demo Vault read-only + local Devnet transactional flows + WCAG 2.2 AA.</td>
              </tr>
              <tr>
                <td>AI Risk Sentinel (Layer A Deterministic + Async Layer B Local Open-Weights)</td>
                <td>
                  <span className="badge badge-safe">
                    <CheckCircle2 size={12} aria-hidden="true" /> Implemented &amp; Verified
                  </span>
                </td>
                <td>Decoupled async inference, semantic factual grounding, memo-echo suppression &amp; fallback.</td>
              </tr>
              <tr>
                <td>Property-Based Fuzzing, Concurrency Locks &amp; Adversarial Certification</td>
                <td>
                  <span className="badge badge-safe">
                    <CheckCircle2 size={12} aria-hidden="true" /> Verified (Internal QA)
                  </span>
                </td>
                <td>12,000 Aiken PBT iterations, 5/5 killed mutants, 20×5 concurrency &amp; provider-ambiguity locks.</td>
              </tr>
              <tr>
                <td>Multi-Tenant Cloud SaaS, External Third-Party Audit &amp; Mainnet Launch</td>
                <td>
                  <span className="badge badge-neutral">Post-Hackathon Roadmap</span>
                </td>
                <td>Commercial roadmap items; not implemented or claimed in this Testnet MVP.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
