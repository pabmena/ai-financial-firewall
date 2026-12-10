import React from "react";
import { CheckCircle2, Clock, Layers, Shield, Target, Users } from "lucide-react";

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
        <span className="badge badge-info">Cardano DevX Hackathon 2026 · Testnet MVP</span>
      </div>

      <div className="grid-2">
        <article className="card">
          <h3 className="card-title">
            <Target size={18} aria-hidden="true" />
            The Business Problem
          </h3>
          <p style={{ marginTop: 0, color: "var(--text-secondary)" }}>
            Organizations operating on-chain treasuries, automated payment pipelines, and emerging
            agentic AI workflows face catastrophic single-point-of-failure exposure: when an
            operational hot key, backend script, or AI agent is compromised, traditional wallets
            expose 100% of treasury liquidity in a single transaction.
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
            Target Audiences
          </h3>
          <ul style={{ margin: 0, paddingLeft: 20, display: "grid", gap: 6, color: "var(--text-secondary)" }}>
            <li>
              <strong>DAO Treasuries:</strong> Bound operational grants and recurring payouts
              without exposing full protocol reserves.
            </li>
            <li>
              <strong>Fintech Companies:</strong> Separate daily disbursement operators from
              budget-renewal governance and cold recovery custody.
            </li>
            <li>
              <strong>AI Agents with Spending Capabilities:</strong> Give autonomous agents bounded
              on-chain budgets enforced deterministically even if prompts or models are hijacked.
            </li>
            <li>
              <strong>Web3 Enterprise Operations &amp; Automated Financial Workflows:</strong> Enforce
              verifiable outflow caps and auditable reconciliation trails.
            </li>
          </ul>
        </article>
      </div>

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
            <li>Unavailable or compromised AI risk layer (protocol remains deterministic).</li>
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
              <strong>Quality Engineering:</strong> 46 own Aiken unit &amp; adversarial tests, Yaci
              DevKit E2E regression, 28 audited Preprod transactions with 0 lovelace discrepancy,
              and Playwright visual/accessibility certification.
            </li>
          </ul>
        </article>

        <article className="card">
          <h3 className="card-title">
            <Clock size={17} aria-hidden="true" />
            Honest Scope &amp; Roadmap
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
        <h3 className="card-title">Implemented vs. Planned Capabilities</h3>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Capability</th>
                <th>Status</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Protected Treasury Vault + MAOB + Independent Authorities (Plutus V3)</td>
                <td>
                  <span className="badge badge-safe">
                    <CheckCircle2 size={12} aria-hidden="true" /> Implemented &amp; Certified (Preprod)
                  </span>
                </td>
                <td>RUN005 &amp; RUN006 certified; 0 lovelace discrepancy across 28 Preprod txs.</td>
              </tr>
              <tr>
                <td>ContractsLibrary Settings Pause/Unpause &amp; Independent Terminal Recovery</td>
                <td>
                  <span className="badge badge-safe">
                    <CheckCircle2 size={12} aria-hidden="true" /> Implemented &amp; Certified (Preprod)
                  </span>
                </td>
                <td>Verified isolated pause rejection (PP031) and combined zero-MAOB + paused recovery (OBS04).</td>
              </tr>
              <tr>
                <td>Enterprise Treasury Protection Console, Simulator, CIP-30 &amp; Audit Center</td>
                <td>
                  <span className="badge badge-safe">
                    <CheckCircle2 size={12} aria-hidden="true" /> Implemented (RUN007)
                  </span>
                </td>
                <td>Connected to live Preprod Demo Vault read-only + local Devnet transactional flows.</td>
              </tr>
              <tr>
                <td>AI Risk Sentinel (Advisory Scoring &amp; Baseline Anomaly Detection)</td>
                <td>
                  <span className="badge badge-warn">Planned (RUN008)</span>
                </td>
                <td>Typed data contracts frozen in RUN007; strictly non-authoritative advisory layer.</td>
              </tr>
              <tr>
                <td>Property-Based Fuzzing, Pitch Deck &amp; Financial Model</td>
                <td>
                  <span className="badge badge-neutral">Planned (RUN009+)</span>
                </td>
                <td>Scheduled for final hardening and competition submission preparation.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
